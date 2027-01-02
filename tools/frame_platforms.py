"""Per-OS grabbers and drivers for the frame probe (E00-S4).

Linux grabs with ffmpeg x11grab under its own Xvfb, drives scale 1 and 2
through Xft.dpi, and compares exactly. macOS grabs with screencapture,
compares only what the screen can show: the capture's pixels per point
must equal the app's device scale, Window.set_ui_scale backs the drawable
at display x ui scale while the window keeps its point size (pkg/ui
mac/shell_mac.m sync_metal_scale), so a ui_scale run on a smaller display
is recorded untested with that reason, never passed. The capture's
embedded ICC profile decides the conversion: only a Display P3 profile is
converted to sRGB, any other profile is compared directly with the
tolerance and its name goes into the report.
"""

import os
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import common  # noqa: E402
import frame_checks as fc  # noqa: E402
import frame_probe as fp  # noqa: E402
import window_probe  # noqa: E402
import x11  # noqa: E402
from window_checks import read_png, write_png  # noqa: E402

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


