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

Exit codes: 1 if a case failed, 0 when nothing failed (outcome "untested"
if a mandatory case is untested).
"""

import argparse
import json
import math
import os
import platform
import shutil
import struct
import subprocess
import sys
import threading
import time
import zlib
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import common  # noqa: E402

TYPED = "a"
OPEN_W_PT, OPEN_H_PT = 640, 480
RESIZE_TO_PX = (600, 440)
XVFB_SCREEN = "-screen 0 1280x800x24"
XVFB_GUARD = "WINDOW_PROBE_UNDER_XVFB"
BIN_PATH = common.TOOLCHAIN_DIR / "bin" / "browser-desktop"
VALUE_KEYS = ("value", "text", "typed", "chars", "content", "input", "query", "body")


# ---------------------------------------------------------------------------
# Pure helpers (unit-tested in tests/test_window_probe.py)


def write_png(path, width, height, rgb):
    """Write 8-bit RGB pixels as a PNG using only zlib and struct."""
    def chunk(tag, data):
        return (
            struct.pack(">I", len(data)) + tag + data
            + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
        )

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    stride = width * 3
    raw = b"".join(b"\x00" + rgb[y * stride:(y + 1) * stride] for y in range(height))
    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(raw, 9))
        + chunk(b"IEND", b"")
    )
    Path(path).write_bytes(png)


def read_png(path):
    """Decode an 8-bit PNG (gray, RGB or RGBA) to (width, height, rgb24 bytes)."""
    data = Path(path).read_bytes()
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("not a PNG")
    pos = 8
    width = height = None
    color_type = None
    idat = bytearray()
    while pos + 8 <= len(data):
        (length,) = struct.unpack_from(">I", data, pos)
        tag = data[pos + 4:pos + 8]
        body = data[pos + 8:pos + 8 + length]
        pos += 12 + length
        if tag == b"IHDR":
            width, height, depth, color_type, _, _, _ = struct.unpack(">IIBBBBB", body)
            if depth != 8 or color_type not in (0, 2, 6):
                raise ValueError(f"unsupported PNG: depth={depth} colortype={color_type}")
        elif tag == b"IDAT":
            idat.extend(body)
        elif tag == b"IEND":
            break
    if width is None:
        raise ValueError("PNG missing IHDR")
    channels = {0: 1, 2: 3, 6: 4}[color_type]
    raw = zlib.decompress(bytes(idat))
    stride = width * channels
    out = bytearray(width * height * 3)
    prev = bytearray(stride)
    for y in range(height):
        off = y * (stride + 1)
        ftype = raw[off]
        row = bytearray(raw[off + 1:off + 1 + stride])
        if ftype == 1:
            for i in range(channels, stride):
                row[i] = (row[i] + row[i - channels]) & 0xFF
        elif ftype == 2:
            for i in range(stride):
                row[i] = (row[i] + prev[i]) & 0xFF
        elif ftype == 3:
            for i in range(stride):
                left = row[i - channels] if i >= channels else 0
                row[i] = (row[i] + (left + prev[i]) // 2) & 0xFF
        elif ftype == 4:
            for i in range(stride):
                a = row[i - channels] if i >= channels else 0
                c = prev[i - channels] if i >= channels else 0
                b = prev[i]
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pred = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                row[i] = (row[i] + pred) & 0xFF
        elif ftype != 0:
            raise ValueError(f"unknown PNG filter {ftype}")
        if color_type == 2:
            out[y * width * 3:(y + 1) * width * 3] = row
        else:
            for x in range(width):
                if color_type == 0:
                    g = row[x]
                    r = g_ = b = g
                else:
                    r, g_, b = row[x * 4], row[x * 4 + 1], row[x * 4 + 2]
                i = (y * width + x) * 3
                out[i], out[i + 1], out[i + 2] = r, g_, b
        prev = row
    return width, height, bytes(out)


def diff_pixels(a, b, width, rect):
    """Positions whose rgb24 pixels differ between `a` and `b` inside `rect`."""
    x0, y0, x1, y1 = rect
    changed = []
    for y in range(y0, y1):
        row = y * width * 3
        for x in range(x0, x1):
            off = row + x * 3
            if a[off:off + 3] != b[off:off + 3]:
                changed.append((x, y))
    return changed


CARET_MAX_BAND_PX = 3
# The text caret is a 1-2 px vertical bar, so its blink never spans more than
# a 3 px column band inside the field; a typed glyph (advance 8.5 pt) always
# spans at least 4 px. That is how a blinking caret is separated from a
# character in the negative control.


def changed_column_band(changed):
    """(min_x, max_x) of changed positions, or None when nothing changed."""
    if not changed:
        return None
    xs = [p[0] for p in changed]
    return min(xs), max(xs)


def band_width(band):
    return 0 if band is None else band[1] - band[0] + 1


INK_MIN_DELTA = 40
INK_INSET_PT = 4


def caret_limit(px_per_pt):
    """The widest column band a caret alone can cover at this scale."""
    return math.ceil(CARET_MAX_BAND_PX * px_per_pt)


def ink_columns(rgb, width, rect, px_per_pt):
    """How many columns of the field hold something other than its background.

    Typing also erases the placeholder, so changed pixels alone do not prove that
    a character was drawn. After typing, the field must still hold more ink than a
    caret. The border is left out because its corners are rounded.
    """
    inset = round(INK_INSET_PT * px_per_pt)
    x0, y0, x1, y1 = rect[0] + inset, rect[1] + inset, rect[2] - inset, rect[3] - inset
    pixels = {
        (x, y): rgb[(y * width + x) * 3:(y * width + x) * 3 + 3]
        for y in range(y0, y1) for x in range(x0, x1)
    }
    if not pixels:
        return 0
    background = Counter(pixels.values()).most_common(1)[0][0]
    return len({
        x for (x, _), p in pixels.items()
        if max(abs(a - b) for a, b in zip(p, background)) > INK_MIN_DELTA
    })


def parse_event_line(line):
    """One app stdout line as a dict, or None: JSON object with event and t_ms."""
    s = line.strip()
    if not s.startswith("{"):
        return None
    try:
        obj = json.loads(s)
    except ValueError:
        return None
    if not isinstance(obj, dict):
        return None
    if not isinstance(obj.get("event"), str) or not obj["event"]:
        return None
    t_ms = obj.get("t_ms")
    if not isinstance(t_ms, (int, float)) or isinstance(t_ms, bool) or t_ms < 0:
        return None
    return obj


def log_leaks_typed_text(lines, typed):
    """Captured output lines that would leak the typed text.

    Rejects any JSON line carrying a value-bearing key, and for typed text
    longer than one character any occurrence as a raw substring (a single
    character cannot be matched against prose without flooding).
    """
    leaks = []
    for line in lines:
        s = line.strip()
        if len(typed) > 1 and typed in line:
            leaks.append(line)
            continue
        if s.startswith("{"):
            try:
                obj = json.loads(s)
            except ValueError:
                continue
            if isinstance(obj, dict) and any(obj.get(k) for k in VALUE_KEYS):
                leaks.append(line)
    return leaks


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


# ---------------------------------------------------------------------------
# App process


class App:
    """The browser.desktop probe process with line-buffered capture."""

    def __init__(self, argv, env):
        self.proc = subprocess.Popen(
            argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, bufsize=1, env=env, start_new_session=True,
        )
        self.lines = []
        self.err_lines = []
        self.lock = threading.Lock()
        self._t_out = threading.Thread(target=self._read, args=(self.proc.stdout, self.lines), daemon=True)
        self._t_err = threading.Thread(target=self._read, args=(self.proc.stderr, self.err_lines), daemon=True)
        self._t_out.start()
        self._t_err.start()

    def _read(self, stream, target):
        for line in stream:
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
        with self.lock:
            raise RuntimeError(
                f"timed out waiting for event={name} after {after}: "
                f"stdout={self.lines!r} stderr={self.err_lines!r}"
            )

    def wait_exit(self, timeout=10.0):
        rc = self.proc.wait(timeout=timeout)
        self._t_out.join(timeout=2.0)
        self._t_err.join(timeout=2.0)
        return rc

    def kill(self):
        if self.proc.poll() is None:
            self.proc.kill()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass


# ---------------------------------------------------------------------------
# Linux scenario


def field_rect_px(win_x, win_y, field_pt, scale_milli):
    fx, fy, fw, fh = field_pt
    scale = scale_milli / 1000.0
    return (
        win_x + round(fx * scale), win_y + round(fy * scale),
        win_x + round((fx + fw) * scale), win_y + round((fy + fh) * scale),
    )


def linux_run_scenario(conn, tag, screens_dir, resize_to=RESIZE_TO_PX):
    """One open -> type -> resize -> close cycle. Returns (case, events)."""
    import x11

    env = {**common.child_env(), "DISPLAY": os.environ["DISPLAY"]}
    if os.environ.get("XAUTHORITY"):
        env["XAUTHORITY"] = os.environ["XAUTHORITY"]
    app = App([str(BIN_PATH), "--window-probe"], env)
    pgid = None
    events = []
    try:
        pgid = process_group(app.proc.pid)
        _, open_ev = app.wait_event("open")
        _, ff_ev = app.wait_event("first_frame")
        if ff_ev.get("focused") is not True:
            raise RuntimeError(f"field not focused on open: {ff_ev}")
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
        x11.type_key(TYPED)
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
        ink = ink_columns(grab2, width, rect, scale_milli / 1000)
        exp_w = round(resize_to[0] * 1000 / scale_milli)
        exp_h = round(resize_to[1] * 1000 / scale_milli)
        conn.resize_window(wid, resize_to[0], resize_to[1])
        _, resize_ev = app.wait_event(
            "resize", timeout=5.0,
            predicate=lambda ev: abs(ev.get("w", -1) - exp_w) <= 1 and abs(ev.get("h", -1) - exp_h) <= 1,
        )
        events.append(resize_ev)
        time.sleep(0.3)
        grab3 = x11.grab_rgb(os.environ["DISPLAY"], width, height)
        write_png(screens_dir / f"{tag}_resized.png", width, height, grab3)

        conn.send_wm_delete(wid)
        rc = app.wait_exit(timeout=10.0)
        with app.lock:
            out_lines = list(app.lines)
            err_lines = list(app.err_lines)
        leaks = log_leaks_typed_text(out_lines + err_lines, TYPED)
        if leaks:
            raise RuntimeError(f"typed text leaked into the log: {len(leaks)} line(s)")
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
                f"native resize reports w={exp_w} h={exp_h}; WM_DELETE_WINDOW close exits 0 within 10s "
                f"with no process left in pgid {pgid}"
            ),
            "observed": {
                "exit_rc": rc,
                "focused": ff_ev.get("focused"),
                "field_pt": ff_ev.get("field_pt"),
                "field_changed_pixels": len(changed),
                "field_changed_column_band_px": band_width(band),
                "typed_ink_columns": ink,
                "caret_limit_px": limit,
                "negative_control": {
                    "changed_pixels": len(idle_changed),
                    "changed_column_band_px": band_width(idle_band),
                    "caret_only": band_width(idle_band) <= limit,
                },
                "resize": {k: resize_ev[k] for k in ("t_ms", "w", "h", "scale_milli")},
                "close": closed[0] if closed else None,
                "processes_left_in_group": left,
                "stderr_lines": err_lines,
                "screens": [os.path.relpath(p, common.ROOT) for p in (initial_png, typed_png)],
            },
            "outcome": "passed" if (
                rc == 0 and band_width(band) > limit and ink > limit
                and band_width(idle_band) <= limit and not left and closed
                and open_ev.get("w") == OPEN_W_PT and open_ev.get("h") == OPEN_H_PT
            ) else "failed",
        }
        return case, events
    except Exception as e:
        app.kill()
        left = processes_in_group(pgid if pgid is not None else app.proc.pid)
        return {
            "id": f"window_{tag}",
            "requirement": "E00-REQ-05, E00-REQ-06",
            "expected": "open focused, first_char with len=1 after native typing, native resize, clean close",
            "observed": {"error": str(e), "stderr": app.err_lines, "processes_left_in_group": left},
            "outcome": "failed",
        }, []


def out_events(lines):
    evs = []
    for line in lines:
        ev = parse_event_line(line)
        if ev:
            evs.append(ev)
    return evs


def linux_no_display(name, env_overrides, display_present):
    """REQ-06: no usable display must exit 2 with the short message, no child."""
    env = {k: v for k, v in common.child_env().items() if k not in ("DISPLAY", "WAYLAND_DISPLAY")}
    env.update(env_overrides)
    app = App([str(BIN_PATH), "--window-probe"], env)
    try:
        pgid = process_group(app.proc.pid)
        rc = app.wait_exit(timeout=10.0)
        with app.lock:
            err_lines = list(app.err_lines)
            out_lines = list(app.lines)
        left = processes_in_group(pgid)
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
        app.kill()
        return {
            "id": f"req06_{name}",
            "requirement": "E00-REQ-06",
            "expected": "exit 2 with the short message and no child",
            "observed": {"error": str(e), "stderr": app.err_lines},
            "outcome": "failed",
        }


def run_linux(out_dir, screens_dir):
    import x11

    if not shutil.which("xvfb-run"):
        common.die(2, "xvfb_missing: xvfb-run is required for the Linux window probe")
    x = x11.X11()
    cases, events = [], []
    try:
        for tag in ("open", "reopen"):
            case, evs = linux_run_scenario(x, tag, screens_dir)
            cases.append(case)
            events.extend({"run": tag, **e} for e in evs)
        cases.append(linux_no_display("display_unset", {}, display_present=False))
        cases.append(linux_no_display("display_bad", {"DISPLAY": ":9999"}, display_present=True))
    finally:
        x.close()
    return cases, events


# ---------------------------------------------------------------------------
# macOS scenario


def macos_run_scenario(tag, screens_dir, resize_to=RESIZE_TO_PX):
    """One macOS cycle through osascript/screencapture. UNTESTED off the runner."""
    import macwin

    env = common.child_env()
    app = App([str(BIN_PATH), "--window-probe"], env)
    events = []
    try:
        _, open_ev = app.wait_event("open")
        _, ff_ev = app.wait_event("first_frame")
        if ff_ev.get("focused") is not True:
            raise RuntimeError(f"field not focused on open: {ff_ev}")
        events += [open_ev, ff_ev]
        pid = app.proc.pid
        macwin.focus_app(pid)
        x, y, w, h = macwin.window_bounds(pid)

        initial_png = screens_dir / f"{tag}_initial.png"
        macwin.capture_region(x, y, w, h, initial_png)
        gw, gh, grab1 = read_png(initial_png)
        px_per_pt = gw / float(w) if w else 1.0
        fx, fy, fw, fh = ff_ev["field_pt"]
        field_rect = (
            round(fx * px_per_pt), round(fy * px_per_pt),
            round((fx + fw) * px_per_pt), round((fy + fh) * px_per_pt),
        )

        # Negative control: second grab before typing; only a caret blink
        # (column band <= 3 px) or nothing may differ inside the field rect.
        time.sleep(0.6)
        idle_png = screens_dir / f"{tag}_idle.png"
        macwin.capture_region(x, y, w, h, idle_png)
        _, _, grab1b = read_png(idle_png)
        idle_changed = diff_pixels(grab1, grab1b, gw, field_rect)
        idle_band = changed_column_band(idle_changed)

        macwin.type_text(TYPED)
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
        ink = ink_columns(grab2, gw, field_rect, px_per_pt)

        exp_w, exp_h = resize_to
        macwin.resize_window(pid, exp_w, exp_h)
        _, resize_ev = app.wait_event(
            "resize", timeout=5.0,
            predicate=lambda ev: abs(ev.get("w", -1) - exp_w) <= 1 and abs(ev.get("h", -1) - exp_h) <= 1,
        )
        events.append(resize_ev)
        time.sleep(0.3)
        macwin.capture_region(x, y, exp_w, exp_h, screens_dir / f"{tag}_resized.png")

        macwin.close_window(pid)
        rc = app.wait_exit(timeout=10.0)
        with app.lock:
            out_lines = list(app.lines)
            err_lines = list(app.err_lines)
        leaks = log_leaks_typed_text(out_lines + err_lines, TYPED)
        if leaks:
            raise RuntimeError(f"typed text leaked into the log: {len(leaks)} line(s)")
        closed = [e for e in out_events(out_lines) if e["event"] == "close"]
        events += closed
        left = macwin.processes_in_group(pid)
        case = {
            "id": f"window_{tag}",
            "requirement": "E00-REQ-05, E00-REQ-06",
            "expected": "same as Linux: focused open, caret-only idle diff, typed char inside the field, resize, clean close",
            "observed": {
                "exit_rc": rc,
                "field_changed_pixels": len(changed),
                "field_changed_column_band_px": band_width(band),
                "typed_ink_columns": ink,
                "caret_limit_px": limit,
                "negative_control": {
                    "changed_pixels": len(idle_changed),
                    "changed_column_band_px": band_width(idle_band),
                    "caret_only": band_width(idle_band) <= limit,
                },
                "close": closed[0] if closed else None,
                "processes_left_in_group": left,
                "stderr_lines": err_lines,
            },
            "outcome": "passed" if (
                rc == 0 and band_width(band) > limit and ink > limit
                and band_width(idle_band) <= limit and closed and not left
            ) else "failed",
        }
        return case, events
    except macwin.MacWinError as e:
        app.kill()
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
            "observed": {"error": f"{e.errclass}: {e.detail}", "stderr": app.err_lines},
            "outcome": "failed",
        }, []
    except Exception as e:
        app.kill()
        return {
            "id": f"window_{tag}",
            "requirement": "E00-REQ-05, E00-REQ-06",
            "expected": "open focused, native type, resize, clean close",
            "observed": {"error": str(e), "stderr": app.err_lines},
            "outcome": "failed",
        }, []


def run_macos(out_dir, screens_dir):
    cases = []
    events = []
    for tag in ("open", "reopen"):
        case, evs = macos_run_scenario(tag, screens_dir)
        cases.append(case)
        events.extend({"run": tag, **e} for e in evs)
    if all(c["outcome"] in ("passed", "untested") for c in cases):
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
    return subprocess.call(cmd, env=env)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="window_probe.py", description=__doc__)
    parser.add_argument("--out", help="report directory (default out/<os>)")
    args = parser.parse_args(argv)

    os_key = common.os_key()
    if os_key == "linux" and os.environ.get(XVFB_GUARD) != "1":
        return reexec_under_xvfb(argv if argv is not None else sys.argv[1:])

    out_dir = Path(args.out) if args.out else common.ROOT / "out" / os_key
    screens_dir = out_dir / "screens"
    screens_dir.mkdir(parents=True, exist_ok=True)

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
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
