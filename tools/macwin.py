"""macOS window helpers for the window probe (E00-S3).

osascript System Events for focus, bounds, typing, resize and the close
button (AXPress); screencapture -x -R for an independent screen grab.

Written from Apple's scripting documentation and pkg/ui/README.md; every
entry point raises MacWinError with a stable error class. UNTESTED locally:
this code has only run on the macos-15 GitHub Actions runner through CI.
Typing (Accessibility) and screen capture (Screen Recording) need TCC
permission on the runner; failures surface as the "tcc_accessibility" and
"tcc_screen_recording" error classes.
"""

import os
import re
import subprocess
import sys
import time


class MacWinError(Exception):
    def __init__(self, errclass, detail):
        super().__init__(f"{errclass}: {detail}")
        self.errclass = errclass
        self.detail = detail


OSASCRIPT_TIMEOUT_S = 30
WINDOW_LOOKUP_TIMEOUT_S = 2.0
WINDOW_LOOKUP_POLL_S = 0.1
WINDOW_LOOKUP_MISS_RE = re.compile(r"Can.t get window 1 of ")


def _run(argv, what):
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=OSASCRIPT_TIMEOUT_S)
    except (OSError, subprocess.SubprocessError) as e:
        raise MacWinError(f"{what}_failed", str(e)) from None
    if r.returncode != 0:
        err = (r.stderr or r.stdout).strip()
        lowered = err.lower()
        if "assistive access" in lowered or "accessibility" in lowered or "not allowed" in lowered:
            raise MacWinError("tcc_accessibility", err)
        raise MacWinError(what, err or f"exit {r.returncode}")
    return (r.stdout or "").strip()


def _run_on_window(cmd, what):
    """Retry only System Events' short gap before a window appears in a listing.

    "Can't get window 1 of ..." means osascript failed before it did
    anything, so repeating the command cannot act twice; a missing button
    or process, TCC refusal and timeouts are raised at once.
    """
    started = time.monotonic()
    retries = 0
    try:
        while True:
            try:
                return _run(cmd, what)
            except MacWinError as e:
                if (e.errclass != what or not WINDOW_LOOKUP_MISS_RE.search(str(e))
                        or time.monotonic() - started >= WINDOW_LOOKUP_TIMEOUT_S):
                    raise
                retries += 1
                time.sleep(WINDOW_LOOKUP_POLL_S)
    finally:
        if retries:
            print(f"macwin: window lookup retried {retries} times ({what})", file=sys.stderr)


def _process_ref(pid):
    return f'(first application process whose unix id is {pid})'


def processes_in_group(pgid):
    """Live process ids in `pgid`. The app is started as its own group leader."""
    r = subprocess.run(["pgrep", "-g", str(pgid)], capture_output=True, text=True, timeout=10)
    if r.returncode not in (0, 1):
        raise MacWinError("process_list", f"pgrep exit {r.returncode}")
    return [int(line) for line in r.stdout.split()]


def focus_app(pid):
    _run(
        ["osascript", "-e",
         f'tell application "System Events" to set frontmost of {_process_ref(pid)} to true'],
        "focus_app",
    )


def window_bounds(pid):
    """(x, y, w, h) of the app's window 1 in points, from System Events."""
    out = _run_on_window(
        ["osascript", "-e",
         f'tell application "System Events" to tell {_process_ref(pid)} '
         'to get {position, size} of window 1'],
        "window_bounds",
    )
    parts = [p.strip() for p in out.replace(" missed value", "").split(",")]
    if len(parts) != 4 or not all(p.lstrip("-").isdigit() for p in parts):
        raise MacWinError("window_bounds", f"unparsable output: {out!r}")
    return tuple(int(p) for p in parts)


def type_text(text):
    modifiers = " using shift down" if text.isupper() else ""
    _run(
        ["osascript", "-e", f'tell application "System Events" to keystroke "{text.lower()}"{modifiers}'],
        "keystroke",
    )


def resize_window(pid, w, h):
    _run_on_window(
        ["osascript", "-e",
         f'tell application "System Events" to tell {_process_ref(pid)} '
         f'to set size of window 1 to {{{w}, {h}}}'],
        "resize_window",
    )


def close_window(pid):
    """AXPress the window's close button (the AXCloseButton subrole)."""
    _run_on_window(
        ["osascript", "-e",
         f'tell application "System Events" to tell {_process_ref(pid)} '
         'to click (first button of window 1 whose subrole is "AXCloseButton")'],
        "close_window",
    )


def capture_region(x, y, w, h, path):
    """Grab a screen rectangle to `path` as PNG (needs Screen Recording TCC)."""
    try:
        r = subprocess.run(
            ["screencapture", "-x", "-R", f"{x},{y},{w},{h}", str(path)],
            capture_output=True, text=True, timeout=OSASCRIPT_TIMEOUT_S,
        )
    except (OSError, subprocess.SubprocessError) as e:
        raise MacWinError("capture_failed", str(e)) from None
    if r.returncode != 0:
        err = (r.stderr or r.stdout).strip()
        lowered = err.lower()
        if "not authorized" in lowered or "could not be authorized" in lowered or "permission" in lowered:
            raise MacWinError("tcc_screen_recording", err)
        raise MacWinError("capture_failed", err or f"exit {r.returncode}")
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        try:
            if os.path.getsize(path) > 0:
                return
        except OSError:
            pass
        time.sleep(0.05)
    raise MacWinError("capture_failed", "screencapture wrote no file")
