"""Desktop window probe (E00-S3, E00-REQ-05/06).

Builds browser.desktop and proves per OS that a real native window opens
with a focused address field, displays the first natively typed character
inside the field rectangle, survives a native resize, closes cleanly
(WM_DELETE_WINDOW / AXPress) with exit 0 and no process left in the
child's process group, and fails cleanly with no display. Runs twice
(open and reopen).

Linux runs under its own `xvfb-run -a -s "-screen 0 1280x800x24"`; typing
is xdotool and grabs are ffmpeg x11grab. macOS types through osascript
System Events and grabs through screencapture; if TCC refuses those, the
affected case is recorded "untested" with the exact error class, never
faked.

PNG screenshots go to <out>/screens/, the report to <out>/window.json.
The typed character is never logged: stdout events carry only the length,
and log_leaks_typed_text() rejects any output line that would leak it.

Exit codes: 1 for failed cases, 3 for missing native typing evidence,
0 for success (the macOS no-server case remains untested).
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
from window_checks import (  # noqa: E402
    CARET_MAX_BAND_PX, band_width, caret_limit, changed_column_band, diff_pixels,
    field_ink, ink_columns, log_leaks_typed_text, parse_event_line, read_png,
    typed_characters_differ, write_png, check_resize,
)

TYPED = {"open": "a", "reopen": "W"}
OPEN_W_PT, OPEN_H_PT = 640, 480
RESIZE_TO_PX = (600, 440)
XVFB_SCREEN = "-screen 0 1280x800x24"
XVFB_GUARD = "WINDOW_PROBE_UNDER_XVFB"
RUN_MARK = "WINDOW_PROBE_RUN"
BIN_PATH = common.TOOLCHAIN_DIR / "bin" / "browser-desktop"


def process_group(pid):
    """The process group id of `pid` from /proc/<pid>/stat, or None."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            stat = f.read()
    except OSError:
        return None
    tail = stat[stat.rindex(b")") + 2:].split()
    return int(tail[2]) if len(tail) > 2 else None


def processes_in_group(pgid):
    """Live process ids whose process group is `pgid` (Linux)."""
    found = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        if process_group(int(entry.name)) == pgid:
            found.append(int(entry.name))
    return found


def processes_with_mark(mark, proc=Path("/proc")):
    """Live process ids started with `mark` in their environment, in any session.

    macOS hides the environment of Apple's own protected programs, so a
    detached /bin/sleep, for example, is not found there. On both systems a
    child started with a cleared environment is not found either.
    """
    found = []
    if common.os_key() == "macos":
        listing = subprocess.run(["ps", "-A", "-E", "-ww", "-o", "pid=,command="],
                                 capture_output=True, timeout=10, check=True)
        return [int(line.split()[0]) for line in listing.stdout.splitlines() if mark.encode() in line]
    for entry in proc.iterdir():
        try:
            if entry.name.isdigit() and mark.encode() in (entry / "environ").read_bytes().split(b"\0"):
                found.append(int(entry.name))
        except OSError:
            pass  # gone already, or another user's process
    return found


# ---------------------------------------------------------------------------
# App process


class App:
    """The browser.desktop probe process with line-buffered capture."""

    def __init__(self, argv, env, stdout=subprocess.PIPE, stdin=None):
        # Inherited by every child, also by one that leaves the group and closes its output.
        self.mark = f"{RUN_MARK}={uuid.uuid4().hex}"
        self.proc = subprocess.Popen(
            argv, stdin=stdin, stdout=stdout, stderr=subprocess.PIPE, text=True, bufsize=1,
            env={**env, RUN_MARK: self.mark.split("=")[1]}, start_new_session=True,
        )
        self.lines = []
        self.err_lines = []
        self.lock = threading.Lock()
        self._t_out = threading.Thread(target=self._read, args=(self.proc.stdout, self.lines), daemon=True)
        self._t_err = threading.Thread(target=self._read, args=(self.proc.stderr, self.err_lines), daemon=True)
        self._t_out.start()
        self._t_err.start()

    def _read(self, stream, target):
        for line in stream or ():  # None when the caller gave its own stdout
            with self.lock:
                target.append(line.rstrip("\n"))

    def wait_event(self, name, timeout=10.0, after=0, predicate=None):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self.lock:
                for i in range(after, len(self.lines)):
                    ev = parse_event_line(self.lines[i])
                    if ev and ev["event"] == name and (predicate is None or predicate(ev)):
                        return i, ev
            if self.proc.poll() is not None:
                break
            time.sleep(0.01)
        raise RuntimeError(f"timed out waiting for event={name} after {after}")

    def wait_exit(self, timeout=10.0, typed=""):
        rc = self.proc.wait(timeout=timeout)
        self._t_out.join(timeout=2.0)
        self._t_err.join(timeout=2.0)
        if self._t_out.is_alive() or self._t_err.is_alive():
            raise RuntimeError("a process still holds the app's output")
        if processes_with_mark(self.mark):
            raise RuntimeError("a process started by the app is still running")
        leaks = log_leaks_typed_text(self.lines + self.err_lines, typed)
        if leaks:
            raise RuntimeError(f"unexpected event or typed text in the log: {len(leaks)} line(s)")
        return rc

    def kill(self):
        """Stop the app, its group and any child that left the group."""
        try:
            os.killpg(self.proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        self.proc.wait()
        for pid in processes_with_mark(self.mark):
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


def sizes_match(open_ev, window_size, resized_size, scale):
    expected = (round(OPEN_W_PT * scale), round(OPEN_H_PT * scale))
    return (window_size == expected and resized_size == RESIZE_TO_PX
            and (open_ev.get("w"), open_ev.get("h")) == (OPEN_W_PT, OPEN_H_PT))


def resized_field(field, delta):
    x, y, w, h = field
    return x, y, w + delta, h


# ---------------------------------------------------------------------------
# Linux scenario


def field_rect_px(win_x, win_y, field_pt, scale_milli):
    fx, fy, fw, fh = field_pt
    scale = scale_milli / 1000.0
    return (
        win_x + round(fx * scale), win_y + round(fy * scale),
        win_x + round((fx + fw) * scale), win_y + round((fy + fh) * scale),
    )


def linux_run_scenario(conn, tag, screens_dir, glyphs, resize_to=RESIZE_TO_PX):
    """One open -> type -> resize -> close cycle. Returns (case, events)."""
    import x11

    env = {**common.child_env(), "DISPLAY": os.environ["DISPLAY"]}
    if os.environ.get("XAUTHORITY"):
        env["XAUTHORITY"] = os.environ["XAUTHORITY"]
    app = App([str(BIN_PATH), "--window-probe"], env)
    events = []
    try:
        pgid = app.proc.pid
        _, open_ev = app.wait_event("open")
        _, ff_ev = app.wait_event("first_frame")
        if ff_ev.get("focused") is not True:
            raise RuntimeError("field not focused on open")
        events += [open_ev, ff_ev]

        wid = x11.wait_for_window(app.proc.pid)
        conn.move_window(wid, 0, 0)
        time.sleep(0.25)
        wx, wy, ww, wh = conn.geometry(wid)

        width, height = x11.screen_size()
        grab1 = x11.grab_rgb(os.environ["DISPLAY"], width, height)
        initial_png = screens_dir / f"{tag}_initial.png"
        write_png(initial_png, width, height, grab1)

        # Negative control: a second grab before typing. Only a blinking caret
        # (a column band of <= 3 px) or nothing may differ inside the field.
        time.sleep(0.6)
        grab1b = x11.grab_rgb(os.environ["DISPLAY"], width, height)
        idle_rect = field_rect_px(wx, wy, ff_ev["field_pt"], open_ev["scale_milli"])
        idle_changed = diff_pixels(grab1, grab1b, width, idle_rect)
        idle_band = changed_column_band(idle_changed)

        conn.focus_window(wid)
        time.sleep(0.1)
        x11.type_key(TYPED[tag])
        _, char_ev = app.wait_event("first_char", timeout=5.0,
                                    predicate=lambda ev: ev.get("len") == 1)
        events.append(char_ev)
        time.sleep(0.2)
        grab2 = x11.grab_rgb(os.environ["DISPLAY"], width, height)
        typed_png = screens_dir / f"{tag}_typed.png"
        write_png(typed_png, width, height, grab2)

        rect = field_rect_px(wx, wy, ff_ev["field_pt"], open_ev["scale_milli"])
        changed = diff_pixels(grab1, grab2, width, rect)
        band = changed_column_band(changed)

        scale_milli = open_ev["scale_milli"]
        limit = caret_limit(scale_milli / 1000)
        scale = scale_milli / 1000
        glyphs[tag] = field_ink(grab2, width, rect, scale)
        exp_w = round(resize_to[0] * 1000 / scale_milli)
        exp_h = round(resize_to[1] * 1000 / scale_milli)
        conn.resize_window(wid, resize_to[0], resize_to[1])
        _, resize_ev = app.wait_event(
            "resize", timeout=5.0,
            predicate=lambda ev: abs(ev.get("w", -1) - exp_w) <= 1 and abs(ev.get("h", -1) - exp_h) <= 1,
        )
        events.append(resize_ev)
        time.sleep(0.3)
        rx, ry, rw, rh = conn.geometry(wid)
        grab3 = x11.grab_rgb(os.environ["DISPLAY"], width, height)
        resized_png = screens_dir / f"{tag}_resized.png"
        write_png(resized_png, width, height, grab3)

        field = resized_field(ff_ev["field_pt"], (rw - ww) / scale)
        rect3 = field_rect_px(rx, ry, field, scale_milli)
        resized_ink, redraw = check_resize(grab3, width, rect3, scale, glyphs[tag])
        window_size, resized_size = (ww, wh), (rw, rh)

        conn.send_wm_delete(wid)
        rc = app.wait_exit(typed=TYPED[tag])
        out_lines, err_lines = app.lines, app.err_lines
        left = processes_in_group(pgid)
        closed = [e for e in out_events(out_lines) if e["event"] == "close"]
        events += closed

        case = {
            "id": f"window_{tag}",
            "requirement": "E00-REQ-05, E00-REQ-06",
            "expected": (
                f"window {OPEN_W_PT}x{OPEN_H_PT}pt opens focused; two grabs without typing differ "
                f"inside the field rectangle only within a {limit}px caret band or not at all; "
                f"the first typed character changes pixels across a wider band inside the field rectangle and leaves more ink there than a caret; "
                f"native resize to {exp_w}x{exp_h}pt retains the glyph; WM_DELETE_WINDOW close exits 0 within 10s "
                f"with no process left in pgid {pgid}"
            ),
            "observed": {
                "exit_rc": rc,
                "focused": ff_ev.get("focused"),
                "field_pt": ff_ev.get("field_pt"),
                "field_changed_pixels": len(changed),
                "field_changed_column_band_px": band_width(band),
                "window_size": window_size,
                "resized_size": resized_size,
                "typed_ink_columns": len(glyphs[tag]),
                "resized_ink_columns": resized_ink,
                "redrawn": redraw,
                "caret_limit_px": limit,
                "negative_control": {
                    "changed_pixels": len(idle_changed),
                    "changed_column_band_px": band_width(idle_band),
                    "caret_only": band_width(idle_band) <= limit,
                },
                "resize": {k: resize_ev[k] for k in ("t_ms", "w", "h", "scale_milli")},
                "close": closed[0] if closed else None,
                "processes_left_in_group": left,
                "stderr_line_count": len(err_lines),
                "screens": [os.path.relpath(p, common.ROOT) for p in (initial_png, typed_png, resized_png)],
            },
            "outcome": "passed" if (
                rc == 0 and band_width(band) > limit and len(glyphs[tag]) > limit
                and redraw and sizes_match(open_ev, window_size, resized_size, scale)
                and band_width(idle_band) <= limit and not left
                and [e.get("reason") for e in closed] == ["closed"]
            ) else "failed",
        }
        return case, events
    except Exception as e:
        left = processes_in_group(pgid)
        return {
            "id": f"window_{tag}",
            "requirement": "E00-REQ-05, E00-REQ-06",
            "expected": "open focused, first_char with len=1 after native typing, native resize, clean close",
            "observed": {"error": str(e), "processes_left_in_group": left},
            "outcome": "failed",
        }, []
    finally:
        app.kill()


def out_events(lines):
    evs = []
    for line in lines:
        ev = parse_event_line(line)
        if ev:
            evs.append(ev)
    return evs


def linux_no_args_opens(conn):
    """No arguments must open the window probe, exactly like --window-probe."""
    import x11

    case = {"id": "no_args_opens", "requirement": "E00-REQ-05",
            "expected": "browser.desktop with no arguments opens the window, closes "
                        "on WM_DELETE_WINDOW and exits 0 with no process left",
            "outcome": "failed"}
    try:
        env = {**common.child_env(), "DISPLAY": os.environ["DISPLAY"]}
        if os.environ.get("XAUTHORITY"):
            env["XAUTHORITY"] = os.environ["XAUTHORITY"]
        app = App([str(BIN_PATH)], env)
        try:
            app.wait_event("open")
            wid = x11.wait_for_window(app.proc.pid)
            conn.move_window(wid, 0, 0)
            time.sleep(0.2)
            conn.send_wm_delete(wid)
            rc = app.wait_exit()
            closed = [e for e in out_events(app.lines) if e["event"] == "close"]
            left = processes_in_group(app.proc.pid)
            case["observed"] = {"exit_rc": rc, "close": closed, "processes_left_in_group": left}
            if rc == 0 and len(closed) == 1 and closed[0].get("reason") == "closed" and not left:
                case["outcome"] = "passed"
        finally:
            app.kill()
    except Exception as e:  # noqa: BLE001
        case["observed"] = {"error": str(e)}
    return case


def linux_no_display(name, env_overrides, display_present):
    """REQ-06: no usable display must exit 2 with the short message, no child."""
    env = {k: v for k, v in common.child_env().items() if k not in ("DISPLAY", "WAYLAND_DISPLAY")}
    env.update(env_overrides)
    app = App([str(BIN_PATH), "--window-probe"], env)
    try:
        rc = app.wait_exit()
        out_lines, err_lines = app.lines, app.err_lines
        left = processes_in_group(app.proc.pid)
        stderr_ok = bool(err_lines) and err_lines[-1] == "desktop: window_unavailable" and all(
            line.startswith("ui ") for line in err_lines[:-1]
        )
        return {
            "id": f"req06_{name}",
            "requirement": "E00-REQ-06",
            "expected": (
                "exit 2, stderr's app line exactly 'desktop: window_unavailable' "
                "(library diagnostics prefixed 'ui ' allowed above it), no child left"
                + (f", DISPLAY={env_overrides.get('DISPLAY')}" if display_present else ", DISPLAY unset")
            ),
            "observed": {"exit_rc": rc, "stderr_lines": err_lines, "stdout_lines": out_lines,
                         "processes_left_in_group": left},
            "outcome": "passed" if (rc == 2 and stderr_ok and not left and not out_lines) else "failed",
        }
    except Exception as e:
        return {
            "id": f"req06_{name}",
            "requirement": "E00-REQ-06",
            "expected": "exit 2 with the short message and no child",
            "observed": {"error": str(e)},
            "outcome": "failed",
        }
    finally:
        app.kill()


def extra_argument():
    """A second argument must be refused, not ignored."""
    app = App([str(BIN_PATH), "--window-probe", "--dump-pattern"], common.child_env())
    case = {"id": "extra_argument", "requirement": "E00-REQ-06", "expected": "exit 2 with the usage line",
            "outcome": "failed"}
    try:
        rc = app.wait_exit()
        usage = len(app.err_lines) == 1 and app.err_lines[0].startswith("usage: ")
        case["observed"] = {"exit_rc": rc, "usage": usage, "stdout_lines": len(app.lines)}
        if rc == 2 and usage and not app.lines:
            case["outcome"] = "passed"
    except Exception as e:
        case["observed"] = {"error": str(e)}
    finally:
        app.kill()
    return case


def linux_stdout_broken(name, stdout):
    """Events that cannot be written close the window and fail. Takes over `stdout`."""
    case = {"id": name, "requirement": "E00-REQ-06",
            "expected": "exit 1 with 'desktop: stdout_write_failed', no process left", "outcome": "failed"}
    env = common.child_env({k: os.environ[k] for k in ("DISPLAY", "XAUTHORITY") if os.environ.get(k)})
    try:
        app = App([str(BIN_PATH), "--window-probe"], env, stdout=stdout)
    finally:
        os.close(stdout)
    try:
        rc = app.wait_exit()
        diagnostic = "desktop: stdout_write_failed" in app.err_lines
        case["observed"] = {"exit_rc": rc, "diagnostic": diagnostic}
        if rc == 1 and diagnostic:
            case["outcome"] = "passed"
    except (RuntimeError, OSError, subprocess.SubprocessError) as e:
        case["observed"] = {"error": str(e)}
    finally:
        app.kill()
    return case


def pipe_without_reader():
    """A write to this descriptor raises SIGPIPE, unlike /dev/full."""
    read_end, write_end = os.pipe()
    os.close(read_end)
    return write_end


def linux_display_lost():
    import x11

    case = {"id": "display_lost", "requirement": "E00-REQ-05",
            "expected": "loss of Xvfb reports display_lost and exits 1", "outcome": "failed"}
    try:
        with x11.temporary_display() as (server, display):
            app = App([str(BIN_PATH), "--window-probe"], common.child_env(display))
            try:
                app.wait_event("first_frame")
                server.terminate()
                server.wait(timeout=5)
                # Mesa's swapchain code sometimes needs 15 s to notice the dead display.
                rc = app.wait_exit(timeout=30)
                closed = [e for e in out_events(app.lines) if e["event"] == "close"]
                diagnostic = "desktop: display_lost" in app.err_lines
                left = processes_in_group(app.proc.pid)
                case["observed"] = {"exit_rc": rc, "close": closed, "diagnostic": diagnostic,
                                    "processes_left_in_group": left}
                if (rc == 1 and diagnostic and not left and len(closed) == 1
                        and closed[0].get("reason") == "display_lost"):
                    case["outcome"] = "passed"
            finally:
                app.kill()
    except Exception as e:
        case["observed"] = {"error": str(e)}
    return case


def run_linux(out_dir, screens_dir):
    import x11

    if not shutil.which("xvfb-run"):
        common.die(2, "xvfb_missing: xvfb-run is required for the Linux window probe")
    x = x11.X11()
    cases, events, glyphs = [], [], {}
    try:
        for tag in ("open", "reopen"):
            case, evs = linux_run_scenario(x, tag, screens_dir, glyphs)
            cases.append(case)
            events.extend({"run": tag, **e} for e in evs)
        cases.append(typed_characters_differ(cases, glyphs))
        cases.append(extra_argument())
        cases.append(linux_no_args_opens(x))
        cases.append(linux_stdout_broken("stdout_full", os.open("/dev/full", os.O_WRONLY)))
        cases.append(linux_stdout_broken("stdout_reader_gone", pipe_without_reader()))
        cases.append(linux_no_display("display_unset", {}, display_present=False))
        cases.append(linux_no_display("display_bad", {"DISPLAY": ":9999"}, display_present=True))
    finally:
        # Xlib terminates the process on I/O errors. During group shutdown
        # the server may already be gone, so let process exit close the fd.
        if not isinstance(sys.exc_info()[1], (SystemExit, KeyboardInterrupt)):
            x.close()
    cases.append(linux_display_lost())
    return cases, events


# ---------------------------------------------------------------------------
# macOS scenario


def macos_run_scenario(tag, screens_dir, glyphs, resize_to=RESIZE_TO_PX):
    """One macOS cycle through osascript/screencapture. UNTESTED off the runner."""
    import macwin

    env = common.child_env()
    app = App([str(BIN_PATH), "--window-probe"], env)
    events = []
    try:
        _, open_ev = app.wait_event("open")
        _, ff_ev = app.wait_event("first_frame")
        if ff_ev.get("focused") is not True:
            raise RuntimeError("field not focused on open")
        events += [open_ev, ff_ev]
        pid = app.proc.pid
        macwin.focus_app(pid)
        x, y, w, h = macwin.window_bounds(pid)

        initial_png = screens_dir / f"{tag}_initial.png"
        macwin.capture_region(x, y, w, h, initial_png)
        gw, gh, grab1 = read_png(initial_png)
        px_per_pt = gw / float(w) if w else 1.0
        field_rect = field_rect_px(0, 0, ff_ev["field_pt"], px_per_pt * 1000)

        # Negative control: second grab before typing; only a caret blink
        # (column band <= 3 px) or nothing may differ inside the field rect.
        time.sleep(0.6)
        idle_png = screens_dir / f"{tag}_idle.png"
        macwin.capture_region(x, y, w, h, idle_png)
        _, _, grab1b = read_png(idle_png)
        idle_changed = diff_pixels(grab1, grab1b, gw, field_rect)
        idle_band = changed_column_band(idle_changed)

        macwin.type_text(TYPED[tag])
        _, char_ev = app.wait_event("first_char", timeout=5.0,
                                    predicate=lambda ev: ev.get("len") == 1)
        events.append(char_ev)
        time.sleep(0.2)
        typed_png = screens_dir / f"{tag}_typed.png"
        macwin.capture_region(x, y, w, h, typed_png)
        gw, gh, grab2 = read_png(typed_png)

        changed = diff_pixels(grab1, grab2, gw, field_rect)
        band = changed_column_band(changed)
        limit = caret_limit(px_per_pt)
        glyphs[tag] = field_ink(grab2, gw, field_rect, px_per_pt)

        exp_w, exp_h = resize_to
        macwin.resize_window(pid, exp_w, exp_h)
        _, resize_ev = app.wait_event(
            "resize", timeout=5.0,
            predicate=lambda ev: abs(ev.get("w", -1) - exp_w) <= 1 and abs(ev.get("h", -1) - exp_h) <= 1,
        )
        events.append(resize_ev)
        time.sleep(0.3)
        rx, ry, rw, rh = macwin.window_bounds(pid)
        resized_png = screens_dir / f"{tag}_resized.png"
        macwin.capture_region(rx, ry, rw, rh, resized_png)
        gw3, _, grab3 = read_png(resized_png)
        scale3 = gw3 / rw
        field = resized_field(ff_ev["field_pt"], rw - w)
        rect3 = field_rect_px(0, 0, field, scale3 * 1000)
        resized_ink, redraw = check_resize(grab3, gw3, rect3, scale3, glyphs[tag])
        window_size, resized_size = (w, h), (rw, rh)
        scale = 1  # System Events reports points, even for Retina captures.

        macwin.close_window(pid)
        rc = app.wait_exit(typed=TYPED[tag])
        out_lines, err_lines = app.lines, app.err_lines
        closed = [e for e in out_events(out_lines) if e["event"] == "close"]
        events += closed
        left = macwin.processes_in_group(pid)
        case = {
            "id": f"window_{tag}",
            "requirement": "E00-REQ-05, E00-REQ-06",
            "expected": "same as Linux: focused open, caret-only idle diff, typed glyph retained on resize to 600x440pt, clean close",
            "observed": {
                "exit_rc": rc,
                "focused": ff_ev["focused"],
                "field_pt": ff_ev["field_pt"],
                "resize": {k: resize_ev[k] for k in ("t_ms", "w", "h", "scale_milli")},
                "field_changed_pixels": len(changed),
                "field_changed_column_band_px": band_width(band),
                "window_size": window_size,
                "resized_size": resized_size,
                "typed_ink_columns": len(glyphs[tag]),
                "resized_ink_columns": resized_ink,
                "redrawn": redraw,
                "caret_limit_px": limit,
                "negative_control": {
                    "changed_pixels": len(idle_changed),
                    "changed_column_band_px": band_width(idle_band),
                    "caret_only": band_width(idle_band) <= limit,
                },
                "close": closed[0] if closed else None,
                "processes_left_in_group": left,
                "stderr_line_count": len(err_lines),
            },
            "outcome": "passed" if (
                rc == 0 and band_width(band) > limit and len(glyphs[tag]) > limit
                and redraw and sizes_match(open_ev, window_size, resized_size, scale)
                and band_width(idle_band) <= limit and not left
                and [e.get("reason") for e in closed] == ["closed"]
            ) else "failed",
        }
        return case, events
    except macwin.MacWinError as e:
        if e.errclass.startswith("tcc_"):
            return {
                "id": f"window_{tag}",
                "requirement": "E00-REQ-05, E00-REQ-06",
                "expected": "natively typed character appears inside the field rectangle",
                "observed": {"untested_reason": f"macOS refused native input or capture: {e.errclass}: {e.detail}"},
                "outcome": "untested",
            }, []
        return {
            "id": f"window_{tag}",
            "requirement": "E00-REQ-05, E00-REQ-06",
            "expected": "open focused, native type, resize, clean close",
            "observed": {"error": f"{e.errclass}: {e.detail}"},
            "outcome": "failed",
        }, []
    except Exception as e:
        return {
            "id": f"window_{tag}",
            "requirement": "E00-REQ-05, E00-REQ-06",
            "expected": "open focused, native type, resize, clean close",
            "observed": {"error": str(e)},
            "outcome": "failed",
        }, []
    finally:
        app.kill()


def run_macos(out_dir, screens_dir):
    cases, events, glyphs = [], [], {}
    for tag in ("open", "reopen"):
        case, evs = macos_run_scenario(tag, screens_dir, glyphs)
        cases.append(case)
        events.extend({"run": tag, **e} for e in evs)
    cases.append(typed_characters_differ(cases, glyphs))
    cases.append(extra_argument())
    cases.append({
        "id": "req06_no_window_server",
        "requirement": "E00-REQ-06",
        "expected": "opening a window with no window-server session exits 2 with the short message",
        "observed": {
            "untested_reason": (
                "no macOS 15 path that runs a process without a window-server session could be "
                "named; the runner always has one, so the no-display case cannot be exercised"
            ),
        },
        "outcome": "untested",
    })
    return cases, events


# ---------------------------------------------------------------------------
# Driver


def build_app():
    compiler = common.compiler_path()
    BIN_PATH.parent.mkdir(parents=True, exist_ok=True)
    result = common.run_child(
        [compiler, "build", "browser.desktop.main", "-o", str(BIN_PATH)],
        cwd=common.ROOT,
    )
    if result.returncode != 0:
        sys.stderr.write(result.stdout.decode("utf-8", "replace"))
        sys.stderr.write(result.stderr.decode("utf-8", "replace"))
        common.die(2, f"build_failed: blood build browser.desktop.main exited {result.returncode}")
    if not BIN_PATH.is_file():
        common.die(2, f"build_failed: no binary at {BIN_PATH}")


def reexec_under_xvfb(args):
    cmd = [
        "xvfb-run", "-a", "-s", XVFB_SCREEN,
        sys.executable, str(Path(__file__).resolve()), *args,
    ]
    env = {**os.environ, XVFB_GUARD: "1"}
    wrapper = subprocess.Popen(cmd, env=env, start_new_session=True)
    try:
        return wrapper.wait()
    finally:
        # SIGTERM lets the inner probe unwind and stop its own app session.
        if wrapper.poll() is None:
            try:
                os.killpg(wrapper.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            wrapper.wait()


def exit_code(cases):
    if any(c["outcome"] == "failed" for c in cases):
        return 1
    passed = {c["id"] for c in cases if c["outcome"] == "passed"}
    required = {"window_open", "window_reopen", "typed_characters_differ"}
    return 0 if required <= passed else 3


def clear_window_screens(screens_dir):
    """Stale window screenshots go; frame_* ones belong to the frame probe."""
    for path in screens_dir.glob("*.png"):
        if path.name.startswith("frame_"):
            continue
        path.unlink()


def main(argv=None):
    common.exit_on_signals()
    parser = argparse.ArgumentParser(prog="window_probe.py", description=__doc__)
    parser.add_argument("--out", help="report directory (default out/<os>)")
    args = parser.parse_args(argv)

    os_key = common.os_key()
    out_dir = Path(args.out) if args.out else common.ROOT / "out" / os_key
    screens_dir = out_dir / "screens"
    screens_dir.mkdir(parents=True, exist_ok=True)

    (out_dir / "window.json").unlink(missing_ok=True)
    clear_window_screens(screens_dir)
    # After the cleanup, so that a failing xvfb-run leaves no old evidence.
    if os_key == "linux" and os.environ.get(XVFB_GUARD) != "1":
        return reexec_under_xvfb(argv if argv is not None else sys.argv[1:])
    build_app()
    if os_key == "linux":
        cases, events = run_linux(out_dir, screens_dir)
    else:
        cases, events = run_macos(out_dir, screens_dir)

    failed = [c for c in cases if c["outcome"] == "failed"]
    untested = [c for c in cases if c["outcome"] == "untested"]
    outcome = "failed" if failed else ("untested" if untested else "passed")
    for c in failed:
        print(f"FAIL {c['id']}: {json.dumps(c['observed'])[:400]}", file=sys.stderr)
    for c in untested:
        print(f"UNTESTED {c['id']}: {c['observed'].get('untested_reason', '')[:200]}", file=sys.stderr)
    common.write_report(
        out_dir / "window.json", "window", outcome, cases,
        events=events,
        screenshots=sorted(p.name for p in screens_dir.glob("*.png")),
    )
    print(f"window probe: {outcome} ({len(cases)} cases: "
          f"{len(cases) - len(failed) - len(untested)} passed, {len(failed)} failed, {len(untested)} untested)")
    return exit_code(cases)


if __name__ == "__main__":
    sys.exit(main())
