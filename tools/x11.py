"""X11 helpers for the window probe (E00-S3).

ctypes libX11 for geometry, focus, move, resize and WM_DELETE_WINDOW;
xdotool for native typing and window lookup; ffmpeg x11grab (draw_mouse 0)
for independent pixel grabs. Derived from the proven E00-S3 window spike.
"""

import ctypes
import ctypes.util
import os
import select
import subprocess
import tempfile
import time
from contextlib import contextmanager

ClientMessage = 33
RevertToPointerRoot = 1
CurrentTime = 0
PropModeReplace = 0


class XClientMessageData(ctypes.Union):
    _fields_ = [("b", ctypes.c_char * 20), ("s", ctypes.c_short * 10), ("l", ctypes.c_long * 5)]


class XClientMessageEvent(ctypes.Structure):
    _fields_ = [
        ("type", ctypes.c_int),
        ("serial", ctypes.c_ulong),
        ("send_event", ctypes.c_int),
        ("display", ctypes.c_void_p),
        ("window", ctypes.c_ulong),
        ("message_type", ctypes.c_ulong),
        ("format", ctypes.c_int),
        ("data", XClientMessageData),
    ]


class XEvent(ctypes.Union):
    _fields_ = [("xclient", XClientMessageEvent), ("pad", ctypes.c_long * 24)]


class X11Error(Exception):
    pass


class X11:
    def __init__(self):
        lib = ctypes.util.find_library("X11") or "libX11.so.6"
        self.lib = ctypes.CDLL(lib)
        self.lib.XOpenDisplay.restype = ctypes.c_void_p
        self.lib.XOpenDisplay.argtypes = [ctypes.c_char_p]
        self.lib.XCloseDisplay.argtypes = [ctypes.c_void_p]
        self.lib.XDefaultRootWindow.restype = ctypes.c_ulong
        self.lib.XDefaultRootWindow.argtypes = [ctypes.c_void_p]
        self.lib.XInternAtom.restype = ctypes.c_ulong
        self.lib.XInternAtom.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
        self.lib.XSendEvent.argtypes = [
            ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int, ctypes.c_long, ctypes.c_void_p
        ]
        self.lib.XFlush.argtypes = [ctypes.c_void_p]
        self.lib.XSync.argtypes = [ctypes.c_void_p, ctypes.c_int]
        self.lib.XResizeWindow.argtypes = [
            ctypes.c_void_p, ctypes.c_ulong, ctypes.c_uint, ctypes.c_uint
        ]
        self.lib.XMoveWindow.argtypes = [
            ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int, ctypes.c_int
        ]
        self.lib.XSetInputFocus.argtypes = [
            ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong
        ]
        self.lib.XGetGeometry.argtypes = [
            ctypes.c_void_p, ctypes.c_ulong,
            ctypes.POINTER(ctypes.c_ulong),
            ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int),
            ctypes.POINTER(ctypes.c_uint), ctypes.POINTER(ctypes.c_uint),
            ctypes.POINTER(ctypes.c_uint), ctypes.POINTER(ctypes.c_uint),
        ]
        self.lib.XTranslateCoordinates.argtypes = [
            ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong,
            ctypes.c_int, ctypes.c_int,
            ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int),
            ctypes.POINTER(ctypes.c_ulong),
        ]
        self.dpy = self.lib.XOpenDisplay(None)
        if not self.dpy:
            raise X11Error("XOpenDisplay failed")
        self.root = self.lib.XDefaultRootWindow(self.dpy)
        self.wm_protocols = self.lib.XInternAtom(self.dpy, b"WM_PROTOCOLS", 0)
        self.wm_delete = self.lib.XInternAtom(self.dpy, b"WM_DELETE_WINDOW", 0)

    def close(self):
        if self.dpy:
            self.lib.XCloseDisplay(self.dpy)
            self.dpy = None

    def geometry(self, win):
        """Absolute (x, y, w, h) of `win` on the root window."""
        root = ctypes.c_ulong()
        x, y = ctypes.c_int(), ctypes.c_int()
        w, h = ctypes.c_uint(), ctypes.c_uint()
        bw, depth = ctypes.c_uint(), ctypes.c_uint()
        ok = self.lib.XGetGeometry(
            self.dpy, win, ctypes.byref(root), ctypes.byref(x), ctypes.byref(y),
            ctypes.byref(w), ctypes.byref(h), ctypes.byref(bw), ctypes.byref(depth),
        )
        if not ok:
            raise X11Error(f"XGetGeometry failed for {win}")
        rx, ry = ctypes.c_int(), ctypes.c_int()
        child = ctypes.c_ulong()
        self.lib.XTranslateCoordinates(
            self.dpy, win, self.root, 0, 0, ctypes.byref(rx), ctypes.byref(ry), ctypes.byref(child)
        )
        return rx.value, ry.value, w.value, h.value

    def move_window(self, win, x, y):
        self.lib.XMoveWindow(self.dpy, win, x, y)
        self.lib.XSync(self.dpy, 0)

    def resize_window(self, win, w, h):
        self.lib.XResizeWindow(self.dpy, win, w, h)
        self.lib.XSync(self.dpy, 0)

    def focus_window(self, win):
        self.lib.XSetInputFocus(self.dpy, win, RevertToPointerRoot, CurrentTime)
        self.lib.XSync(self.dpy, 0)

    def send_wm_delete(self, win):
        ev = XEvent()
        ev.xclient.type = ClientMessage
        ev.xclient.serial = 0
        ev.xclient.send_event = 1
        ev.xclient.display = self.dpy
        ev.xclient.window = win
        ev.xclient.message_type = self.wm_protocols
        ev.xclient.format = 32
        ev.xclient.data.l[0] = self.wm_delete
        ev.xclient.data.l[1] = CurrentTime
        self.lib.XSendEvent(self.dpy, win, 0, 0, ctypes.byref(ev))
        self.lib.XFlush(self.dpy)


def wait_for_window(pid, timeout=10.0):
    """The X11 window id of `pid` via xdotool, polling until it maps."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        r = subprocess.run(
            ["xdotool", "search", "--pid", str(pid)],
            capture_output=True, text=True, check=False,
        )
        ids = [int(x) for x in r.stdout.split() if x.isdigit()]
        if ids:
            return ids[0]
        time.sleep(0.05)
    raise X11Error(f"window for pid {pid} not found")


def type_key(key):
    if key.isupper():
        key = "shift+" + key.lower()
    subprocess.run(["xdotool", "key", key], check=True)


def grab_rgb(display, width, height):
    """One frame of the whole screen as raw rgb24 bytes, cursor not drawn."""
    raw = subprocess.run(
        [
            "ffmpeg", "-loglevel", "error", "-nostdin",
            "-f", "x11grab", "-draw_mouse", "0",
            "-video_size", f"{width}x{height}",
            "-i", display, "-frames:v", "1",
            "-f", "rawvideo", "-pix_fmt", "rgb24", "-",
        ],
        capture_output=True, check=True, timeout=60,
    ).stdout
    if len(raw) != width * height * 3:
        raise X11Error(f"grab length {len(raw)} != {width * height * 3}")
    return raw


def screen_size():
    out = subprocess.run(["xdpyinfo"], capture_output=True, text=True, check=True).stdout
    for line in out.splitlines():
        if line.strip().startswith("dimensions:"):
            dims = line.split()[1]
            w, h = dims.split("x")
            return int(w), int(h)
    raise X11Error("xdpyinfo reported no dimensions")


@contextmanager
def temporary_display():
    """A second, authenticated Xvfb that the display-loss case can stop."""
    with tempfile.TemporaryDirectory() as tmp:
        auth = os.path.join(tmp, "Xauthority")
        env = {**os.environ, "XAUTHORITY": auth}
        # Xvfb reads the cookie on startup. Add the dynamically allocated
        # display number to the client's authority file once it is known.
        cookie = os.urandom(16).hex()

        def authorize(display):
            subprocess.run(["xauth", "source", "-"], env=env, check=True,
                           input=f"add {display} . {cookie}\n", text=True)

        open(auth, "wb").close()
        authorize(":0")
        server = subprocess.Popen(
            ["Xvfb", "-displayfd", "1", "-nolisten", "tcp", "-auth", auth],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        try:
            if not select.select([server.stdout], [], [], 10)[0]:
                raise X11Error("temporary Xvfb timed out")
            number = server.stdout.readline().strip()
            if not number.isdigit():
                raise X11Error("temporary Xvfb failed to start")
            display = ":" + number.decode("ascii")
            authorize(display)
            yield server, {"DISPLAY": display, "XAUTHORITY": auth}
        finally:
            server.kill()
            server.wait()
            server.stdout.close()
