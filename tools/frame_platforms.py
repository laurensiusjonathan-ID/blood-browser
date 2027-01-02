"""Native process, display configuration and screen capture for E00-S4."""

import os
import re
import subprocess
import sys
import threading
import time
import unicodedata
from contextlib import contextmanager
from dataclasses import dataclass

import common
import frame_checks as fc
import window_probe
import x11
from window_checks import read_png

OPEN = (480, 360)


@dataclass
class Capture:
    width: int
    height: int
    rgb: bytes
    profile: str = "none"


@dataclass
class Watch:
    """Screen recording accumulated while a refused frame could be visible.

    frames counts the recorded frames, changed_frames those that differ from
    the first one. Only the first and the first changed frame are kept, so a
    long watch never stores every frame. max_gap_ms is the longest interval
    the recorder left between two frames, on Linux between arrivals and on
    macOS between grab starts; last_frame_at is the moment the next gap is
    measured from, so leaving the watch can fold in the final gap. macOS
    grabs so slowly that a shorter flash can fall between two grabs;
    max_gap_ms keeps that residual risk visible.
    """
    frames: int = 0
    changed_frames: int = 0
    first: bytes = b""
    first_changed: bytes = b""
    max_gap_ms: float = 0.0
    last_frame_at: object = None
    error: object = None

    def add_frame(self, frame):
        if self.frames == 0:
            self.first = frame
        elif frame != self.first:
            self.changed_frames += 1
            if not self.first_changed:
                self.first_changed = frame
        self.frames += 1

    def frame_at(self, now):
        """Account one frame (or grab start on macOS) arrived at `now`."""
        if self.last_frame_at is not None:
            gap = (now - self.last_frame_at) * 1000
            if gap > self.max_gap_ms:
                self.max_gap_ms = gap
        self.last_frame_at = now

    def gap_since_last_frame(self):
        """The interval from the last accounted moment to now, in ms."""
        if self.last_frame_at is None:
            return 0.0
        return (time.monotonic() - self.last_frame_at) * 1000


def rect_bytes(capture, rect):
    """The rgb24 bytes of `rect` inside a full-screen capture."""
    x, y, w, h = rect
    if x + w > capture.width or y + h > capture.height:
        raise ValueError("capture smaller than watched rectangle")
    return b"".join(
        capture.rgb[(row * capture.width + x) * 3:(row * capture.width + x + w) * 3]
        for row in range(y, y + h)
    )


class FrameApp(window_probe.App):
    def __init__(self, args, env):
        super().__init__([str(window_probe.BIN_PATH), *args], env, stdin=subprocess.PIPE)
        self.cursor = 0

    def send(self, line):
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()

    def event(self, name, action=None, timeout=5):
        i, ev = self.wait_event(name, timeout=timeout, after=self.cursor,
                                predicate=lambda e: action is None or e.get("action") == action)
        self.cursor = i + 1
        if fc.parse_frame_event(self.lines[i]) is None:
            raise ValueError("invalid frame event")
        return ev

    def wait_exit(self, timeout=10):
        rc = self.proc.wait(timeout=timeout)
        for thread in (self._t_out, self._t_err):
            thread.join(timeout=2)
            if thread.is_alive():
                raise RuntimeError("output pipe still open")
        if window_probe.processes_with_mark(self.mark):
            raise RuntimeError("app left a running process")
        if fc.event_leaks(self.lines):
            raise RuntimeError("invalid stdout")
        return rc


@contextmanager
def application(args, env):
    app = FrameApp(args, env)
    try:
        yield app
    finally:
        app.kill()
        for pipe in (app.proc.stdin, app.proc.stdout, app.proc.stderr):
            pipe.close()


class LinuxGrabber:
    tolerance = 0
    ui_scale = 1
    watch_min_frames = 10
    watch_max_gap_ms = 100

    def __init__(self, conn, pid, scale):
        self.conn = conn
        self.scale = scale
        self.wid = x11.wait_for_window(pid)
        conn.move_window(self.wid, 0, 0)
        self.width, self.height = x11.screen_size()

    def grab(self):
        rgb = x11.grab_rgb(os.environ["DISPLAY"], self.width, self.height)
        return Capture(self.width, self.height, rgb)

    @contextmanager
    def watch(self, rect):
        """Record the image area while the body runs (E00-REQ-08).

        ffmpeg x11grab writes raw rgb24 frames of exactly the rectangle at
        60 fps. Recording has begun before the body's first statement: the
        context is entered only once the first frame has arrived. The reader
        thread keeps the first and the first changed frame only, and measures
        each gap at the frame's arrival, so a burst after a pause still shows
        the pause. A recorder that dies or stalls before the body ends cannot
        stay silent: leaving raises unless the body raised first.
        """
        x, y, w, h = rect
        size = w * h * 3
        watch = Watch()
        first_frame = threading.Event()
        cmd = [
            "ffmpeg", "-loglevel", "error", "-nostdin",
            "-f", "x11grab", "-draw_mouse", "0", "-framerate", "60",
            "-video_size", f"{w}x{h}",
            "-i", f"{os.environ['DISPLAY']}+{x},{y}",
            "-f", "rawvideo", "-pix_fmt", "rgb24", "-",
        ]
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

        def record():
            try:
                while True:
                    frame = proc.stdout.read(size)
                    if len(frame) < size:
                        break
                    watch.frame_at(time.monotonic())
                    watch.add_frame(frame)
                    if watch.frames == 1:
                        first_frame.set()
            except Exception as error:  # noqa: BLE001
                watch.error = error
            finally:
                first_frame.set()

        reader = threading.Thread(target=record, name="frame-watch", daemon=True)
        reader.start()
        try:
            if not first_frame.wait(5.0):
                raise RuntimeError("watch: no frame within 5 s")
            yield watch
            # The body is over; the moment the watch is left is also a gap a
            # hung recorder must show.
            watch.max_gap_ms = max(watch.max_gap_ms, watch.gap_since_last_frame())
            if proc.poll() is not None:
                watch.error = "recorder exited while the body was running"
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            reader.join(timeout=5)
            proc.stdout.close()
            if reader.is_alive():
                raise RuntimeError("watch: reader thread did not stop")
        if watch.frames == 0:
            raise RuntimeError("watch: recorder produced no frame")
        if watch.error is not None:
            raise RuntimeError("watch: recorder stopped early")

    def resize(self, w, h):
        self.conn.resize_window(self.wid, w, h)


class MacGrabber:
    """System Events and -R use screen points. PNG dimensions give actual pixels.

    Blood c28f090, mac/shell_mac.m setFrameSize: divides bounds by ui_scale
    for document windows. sync_metal_scale multiplies that logical size by
    display_scale * ui_scale. A 2x zoom on 1x thus has half as many logical
    points and the same physical pixel count. Never resample the capture.
    """
    tolerance = 2
    watch_min_frames = 2
    watch_max_gap_ms = None

    def __init__(self, macwin, pid, screens_dir, tag, ui_scale=1):
        self.m = macwin
        self.pid = pid
        self.screens_dir = screens_dir
        self.tag = tag
        self.path = screens_dir / f"{tag}_grab.png"
        self.ui_scale = ui_scale
        _, _, w, h = macwin.window_bounds(pid)
        # FullSizeContentView normally covers the whole frame. Any outer
        # decoration is separate from the inset *inside* the content view.
        self.extra = h - OPEN[1]
        if w != OPEN[0] or self.extra < 0:
            raise ValueError("unexpected window bounds")
        self.display_scale = None
        self.grab()
        self.scale = self.display_scale * ui_scale

    def grab(self):
        return self.grab_to(self.path)

    def _bounds(self):
        x, y, w, h = self.m.window_bounds(self.pid)
        return x, y, w, h - self.extra

    def _grab_area(self, path, area):
        x, y, w, h = area
        path.unlink(missing_ok=True)
        self.m.capture_region(x, y + self.extra, w, h, path)
        gw, gh, rgb = read_png(path)
        ratio = gw // w
        if (ratio not in (1, 2) or (gw, gh) != (w * ratio, h * ratio)
                or self.display_scale not in (None, ratio)):
            raise CaptureScaleError()
        self.display_scale = ratio
        return Capture(gw, gh, rgb, fc.png_profile_name(path.read_bytes()))

    def grab_to(self, path):
        return self._grab_area(path, self._bounds())

    @contextmanager
    def watch(self, rect):
        """Record the image area with repeated grabs while the body runs.

        screencapture is slow, so a shorter flash can fall between two grabs;
        the largest interval between two grab starts is reported as
        max_gap_ms, and leaving folds in the interval from the last grab
        start. Only this thread uses screencapture while the watch runs, and
        the watch png is deleted afterwards. The area is looked up once
        before recording starts, so a window that disappears or moves shows
        up as changed pixels.
        """
        path = self.screens_dir / f"{self.tag}_watch.png"
        area = self._bounds()
        watch = Watch()
        first_frame = threading.Event()
        stop = threading.Event()

        def record():
            try:
                while not stop.is_set():
                    watch.frame_at(time.monotonic())
                    watch.add_frame(rect_bytes(self._grab_area(path, area), rect))
                    if watch.frames == 1:
                        first_frame.set()
            except Exception as error:  # noqa: BLE001
                watch.error = error
            finally:
                first_frame.set()

        reader = threading.Thread(target=record, name="frame-watch", daemon=True)
        reader.start()
        try:
            if not first_frame.wait(5.0):
                raise RuntimeError("watch: no frame within 5 s")
            yield watch
            watch.max_gap_ms = max(watch.max_gap_ms, watch.gap_since_last_frame())
        finally:
            stop.set()
            reader.join(timeout=10)
            path.unlink(missing_ok=True)
            if reader.is_alive():
                raise RuntimeError("watch: grab thread did not stop")
        if watch.frames == 0:
            raise RuntimeError("watch: recorder produced no frame")
        if watch.error is not None:
            raise RuntimeError("watch: recorder stopped early")

    def resize(self, w, h):
        if w % self.display_scale or h % self.display_scale:
            raise ValueError("fractional screen point")
        self.m.resize_window(self.pid, w // self.display_scale, h // self.display_scale + self.extra)


class CaptureScaleError(Exception):
    """The capture cannot be compared at one pixel per backing texel."""


def linux_env():
    return common.child_env({k: os.environ[k] for k in ("DISPLAY", "XAUTHORITY") if k in os.environ})


def set_linux_scale(scale):
    subprocess.run(["xrdb", "-load"], input=f"Xft.dpi: {96 * scale}\n",
                   text=True, check=True, capture_output=True, timeout=5)


def _safe_detail(detail):
    """First non-blank line, control characters gone, absolute paths blanked."""
    line = next((line for line in str(detail).splitlines() if line.strip()), "")
    clean = "".join(ch for ch in line if unicodedata.category(ch) != "Cc")
    return re.sub(r"/\S+", "<path>", clean)[:120]


def failed_case(tag, error):
    # The report holds the helper's first output line, cut and with absolute
    # paths removed; the probe's own log line holds only names.
    observed = {"error": type(error).__name__}
    errclass = getattr(error, "errclass", None)
    if isinstance(errclass, str):
        observed["error_class"] = errclass
        detail = _safe_detail(getattr(error, "detail", ""))
        if detail:
            observed["error_detail"] = detail
    return {"id": tag, "requirement": "E00-REQ-07", "expected": "probe completes",
            "observed": observed, "outcome": "failed"}


def run_plan(cases, events, tag, plan):
    """One failed plan must not erase earlier evidence or prevent later plans."""
    try:
        plan_cases, plan_events = plan()
        cases.extend(plan_cases)
        events.extend({"run": tag, **event} for event in plan_events)
    except Exception as error:
        cases.append(failed_case(tag, error))


def linux_run(screens_dir, scenario):
    cases, events = [], []

    def run(scale, tag):
        set_linux_scale(scale)
        with application(["--frame-probe"], linux_env()) as app:
            opened = app.event("open")
            grabber = LinuxGrabber(conn, app.proc.pid, scale)
            return scenario(app, grabber, opened, tag, screens_dir)

    conn = x11.X11()
    try:
        for scale in (1, 2):
            tag = f"frame_scale{scale}"
            run_plan(cases, events, tag, lambda: run(scale, tag))
        set_linux_scale(1)
        run_plan(cases, events, "frame_cli", lambda: (linux_cli_cases(conn), []))
    finally:
        if not isinstance(sys.exc_info()[1], (SystemExit, KeyboardInterrupt)):
            conn.close()
    return cases, events


def macos_run(screens_dir, scenario):
    import macwin

    cases, events = [], []
    native = None

    def run(tag, zoom):
        nonlocal native
        args = ["--frame-probe"] + (["--ui-scale", "2000"] if zoom else [])
        with application(args, common.child_env()) as app:
            opened = app.event("open")
            macwin.focus_app(app.proc.pid)
            try:
                grabber = MacGrabber(macwin, app.proc.pid, screens_dir, tag, 2 if zoom else 1)
                if not zoom:
                    native = grabber.display_scale
                elif grabber.scale != 2 or opened["scale_milli"] != 2000:
                    raise CaptureScaleError()
                return scenario(app, grabber, opened, tag, screens_dir)
            except CaptureScaleError:
                if not zoom:
                    raise
                app.send("quit")
                rc = app.wait_exit()
                return [{"id": tag, "requirement": "E00-REQ-07",
                         "expected": "2x UI scale with one captured pixel per backing texel",
                         "observed": {"exit_rc": rc, "scale_milli": opened["scale_milli"],
                                      "untested_reason": "capture and 2x backing pixels cannot be matched 1:1"},
                         "outcome": "untested" if rc == 0 else "failed"}], [opened]

    run_plan(cases, events, "frame_display", lambda: run("frame_display", False))
    if native == 2:
        cases.append({"id": "frame_scale1", "requirement": "E00-REQ-07",
                      "expected": "1x screen comparison", "outcome": "untested",
                      "observed": {"untested_reason": "2x display, minimum UI scale is 0.75x"}})
    else:
        run_plan(cases, events, "frame_ui_scale", lambda: run("frame_ui_scale", True))
    return cases, events


def linux_cli_cases(conn):
    cases = []
    env = linux_env()

    def record(name, expected, ok, **observed):
        cases.append({"id": name, "requirement": "E00-REQ-07", "expected": expected,
                      "observed": observed, "outcome": "passed" if ok else "failed"})

    for args, label in (
        (["--frame-probe", "--ui-scale"], "missing_value"),
        (["--frame-probe", "--ui-scale", "abc"], "non_numeric_value"),
        (["--frame-probe", "--ui-scale", "1e3"], "non_integer_value"),
        (["--frame-probe", "--width"], "missing_width"),
        (["--frame-probe", "--height", "0"], "zero_height"),
        (["--frame-probe", "--width", "18446744073709551616"], "overflow"),
        (["--frame-probe", "--bogus", "1"], "unknown_option"),
        (["--frame-probe", "--width", "640", "--width"], "dangling_option"),
        (["--window-probe", "--ui-scale", "2000"], "options_after_window_probe"),
    ):
        with application(args, env) as app:
            rc = app.wait_exit()
            usage = len(app.err_lines) == 1 and app.err_lines[0].startswith("usage: browser.desktop")
            record(f"cli_refused_{label}", "usage on stderr and exit 2",
                   rc == 2 and usage and not app.lines, exit_rc=rc, usage_on_stderr=usage)

    for label, args, scale, size in (
        ("ui_scale_2000", ["--ui-scale", "2000"], 2000, OPEN),
        ("width_height", ["--width", "500", "--height", "400"], 1000, (500, 400)),
    ):
        with application(["--frame-probe", *args], env) as app:
            ev = app.event("open")
            app.send("quit")
            rc = app.wait_exit()
            record(f"cli_{label}", "requested geometry and clean exit",
                   rc == 0 and ev["scale_milli"] == scale and ev["rect"] == fc.expected_page_rect(*size, scale),
                   exit_rc=rc, scale_milli=ev["scale_milli"], rect=ev["rect"])

    for label, data, want, diagnostic in (
        ("read_ahead", b"hold\nrelease\n", 0, None),
        ("oversized", b"x" * 4097 + b"\n", 1, "stdin_line_too_long"),
        ("not_utf8", b"\xff\n", 1, "stdin_not_utf8"),
        ("invalid_at_eof", b"\xff", 1, "stdin_not_utf8"),
        ("native_close", None, 0, None),
    ):
        with application(["--frame-probe"], env) as app:
            app.event("open")
            if data is None:
                conn.send_wm_delete(x11.wait_for_window(app.proc.pid))
            else:
                app.proc.stdin.buffer.write(data)
                app.proc.stdin.buffer.flush()
                if label == "read_ahead":
                    app.event("held")
                    app.event("released")
                app.proc.stdin.close()
            rc = app.wait_exit()
            close = fc.parse_frame_event(app.lines[-1])
            ok = close["event"] == "close" and close["reason"] == "closed"
            record(f"frame_{label}", f"close event and exit {want}",
                   ok and rc == want and (not diagnostic or f"desktop: {diagnostic}" in app.err_lines),
                   exit_rc=rc, close_event=ok)
    with x11.temporary_display() as (server, display):
        with application(["--frame-probe"], common.child_env(display)) as app:
            app.event("open")
            server.terminate()
            server.wait(timeout=5)
            rc = app.wait_exit(timeout=30)
            close = fc.parse_frame_event(app.lines[-1])
            record("frame_display_lost", "display loss closes with a diagnostic and exit 1",
                   rc == 1 and close["event"] == "close" and close["reason"] == "display_lost"
                   and "desktop: display_lost" in app.err_lines, exit_rc=rc, reason=close["reason"])
    return cases
