"""Pure comparison checks for the frame probe (E00-S4).

Everything here is standard library only and takes no I/O beyond the fixture
files it is handed, so tools/frame_probe.py can run it against any grab and
tests/test_frame_checks.py can exercise it without a display.

The expected bytes are computed from the hand written fixtures in
tests/fixtures/pattern/, never from Blood code: reference.json for the
pattern (scaled by nearest neighbour, source = (2x + 1) / size) and
composite.json for the alpha composition over black and white.
"""

import json
import zlib
from functools import lru_cache
from pathlib import Path

import window_checks

ROOT = Path(__file__).resolve().parent.parent
REFERENCE = ROOT / "tests" / "fixtures" / "pattern" / "reference.json"
COMPOSITE = ROOT / "tests" / "fixtures" / "pattern" / "composite.json"

MAX_REPORTED = 10


# ---------------------------------------------------------------------------
# Fixtures


def load_reference(path=REFERENCE):
    with open(path, "rb") as f:
        return json.load(f)


def load_composite(path=COMPOSITE):
    with open(path, "rb") as f:
        return json.load(f)


def fixture_pixels(fix):
    """Fixture rows of `rrggbb`-or-`rrggbbaa` hex cells as (r, g, b, a) tuples.

    Alpha defaults to ff when the fixture spells only the color.
    """
    rows = []
    for row in fix["rows"] if "rows" in fix else fix:
        cells = []
        for cell in row:
            r, g, b = int(cell[0:2], 16), int(cell[2:4], 16), int(cell[4:6], 16)
            a = int(cell[6:8], 16) if len(cell) >= 8 else 255
            cells.append((r, g, b, a))
        rows.append(cells)
    return rows


def check_composite_fixture(fix=load_composite()):
    """Re-derive every fixture value from the note's formula; None when it holds.

    Per channel out = (s*a + b*(255-a) + 127) / 255 with integer division, and
    the output alpha is ff (E00-REQ-09).
    """
    def channel(s, a, b):
        return (s * a + b * (255 - a) + 127) // 255

    def compose(fg, bg):
        a = fg[3]
        return tuple(channel(fg[i], a, bg[i]) for i in range(3)) + (255,)

    problems = []
    for sample in fix["samples"]:
        fg = sample["fg"]
        fr, fgc, fb, fa = int(fg[0:2], 16), int(fg[2:4], 16), int(fg[4:6], 16), int(fg[6:8], 16)
        for key, bg in (("over_black", (0, 0, 0)), ("over_white", (255, 255, 255))):
            want = sample[key]
            got = compose((fr, fgc, fb, fa), bg)
            spelled = "".join(f"{c:02x}" for c in got)
            if spelled != want:
                problems.append({"fg": fg, key: want, "formula": spelled})
    return problems or None


# ---------------------------------------------------------------------------
# Expected frame bytes


def scale_rows(rows, w, h):
    """RGBA byte stream for `rows` scaled to w x h by nearest neighbour.

    Each output pixel takes the source pixel under its centre, so source x is
    (2x + 1) / width — the rule the engine documents for pattern_scaled. On
    even sizes it is equivalent to floor(2x / width).
    """
    sh, sw = len(rows), len(rows[0])
    scaled = [b"".join(bytes(row[min((2 * x + 1) // w, sw - 1)]) for x in range(w))
              for row in rows]
    return b"".join(scaled[min((2 * y + 1) // h, sh - 1)] for y in range(h))


def expected_pattern_bytes(w, h, overrides=(), reference=None):
    """The scaled reference pattern with `overrides` [(x, y, 0xRRGGBBAA)] applied
    to the scaled frame, in texel coordinates of the device rectangle."""
    ref = reference or load_reference()
    rows = fixture_pixels(ref)
    data = bytearray(scale_rows(rows, w, h))
    for x, y, color in overrides:
        if 0 <= x < w and 0 <= y < h:
            o = (y * w + x) * 4
            data[o] = (color >> 24) & 255
            data[o + 1] = (color >> 16) & 255
            data[o + 2] = (color >> 8) & 255
            data[o + 3] = color & 255
    return bytes(data)


def expected_alpha_bytes(w, h, over_white, fix=None):
    """The composited alpha sample scaled to w x h over black or white."""
    fix = fix or load_composite()
    rows = fixture_pixels(fix["over_white_rows" if over_white else "over_black_rows"])
    return scale_rows(rows, w, h)


# ---------------------------------------------------------------------------
# Hashing and comparison


def fnv1a64(data):
    h = 0xCBF29CE484222325
    for byte in data:
        h = ((h ^ byte) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def pixel_at(rgb24, stride_px, x, y):
    o = (y * stride_px + x) * 3
    return (rgb24[o], rgb24[o + 1], rgb24[o + 2])


def diff_pixels(a, b, stride_px, rect):
    """Positions whose rgb24 pixels differ between `a` and `b` inside `rect`."""
    x0, y0, x1, y1 = rect
    return [(x, y) for y in range(y0, y1) for x in range(x0, x1)
            if a[(y * stride_px + x) * 3:(y * stride_px + x) * 3 + 3]
            != b[(y * stride_px + x) * 3:(y * stride_px + x) * 3 + 3]]


def srgb_to_lin(u8):
    c = u8 / 255.0
    return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4


def lin_to_srgb_u8(c):
    c = max(0.0, min(1.0, c))
    s = c * 12.92 if c <= 0.0031308 else 1.055 * (c ** (1.0 / 2.4)) - 0.055
    return int(round(s * 255.0))


# The published Display P3 -> XYZ (D65) and XYZ -> sRGB matrices (ICC/Apple).
# Both color spaces share the D65 white point, so grays and white are unchanged.
_P3_TO_XYZ = (
    0.4865709, 0.2656677, 0.1982173,
    0.2289746, 0.6917385, 0.0792869,
    0.0000000, 0.0451134, 1.0439444,
)
_XYZ_TO_SRGB = (
    3.2409699, -1.5373832, -0.4986108,
    -0.9692436, 1.8759675, 0.0415551,
    0.0556301, -0.2039770, 1.0569715,
)


@lru_cache(maxsize=256)
def p3_to_srgb(r, g, b):
    """Display P3 8-bit colors converted to sRGB through linear light."""
    lin = [srgb_to_lin(c) for c in (r, g, b)]
    xyz = [
        _P3_TO_XYZ[0] * lin[0] + _P3_TO_XYZ[1] * lin[1] + _P3_TO_XYZ[2] * lin[2],
        _P3_TO_XYZ[3] * lin[0] + _P3_TO_XYZ[4] * lin[1] + _P3_TO_XYZ[5] * lin[2],
        _P3_TO_XYZ[6] * lin[0] + _P3_TO_XYZ[7] * lin[1] + _P3_TO_XYZ[8] * lin[2],
    ]
    out = []
    for row in range(3):
        s = _XYZ_TO_SRGB[row * 3] * xyz[0] + _XYZ_TO_SRGB[row * 3 + 1] * xyz[1] + _XYZ_TO_SRGB[row * 3 + 2] * xyz[2]
        out.append(lin_to_srgb_u8(s))
    return tuple(out)


def icc_description(icc):
    """Read the profileDescriptionTag (ICC v2 ASCII or v4 localized Unicode)."""
    def number(data, offset):
        return int.from_bytes(data[offset:offset + 4], "big")

    for offset in range(132, min(len(icc), 132 + 12 * number(icc, 128)), 12):
        if icc[offset:offset + 4] != b"desc":
            continue
        start = number(icc, offset + 4)
        tag = icc[start:start + number(icc, offset + 8)]
        if tag[:4] == b"desc":
            return tag[12:12 + number(tag, 8)].rstrip(b"\0").decode("ascii", "replace")
        if tag[:4] == b"mluc":
            for i in range(16, min(len(tag), 16 + 12 * number(tag, 8)), 12):
                if tag[i:i + 2] == b"en" or number(tag, 8) == 1:
                    pos = number(tag, i + 8)
                    return tag[pos:pos + number(tag, i + 4)].decode("utf-16-be", "replace")
    return ""


def png_profile_name(png_bytes):
    """Prefer the ICC description over a generic iCCP chunk keyword."""
    if png_bytes[:8] != b"\x89PNG\r\n\x1a\n":
        return "none"
    pos = 8
    while pos + 12 <= len(png_bytes):
        length = int.from_bytes(png_bytes[pos:pos + 4], "big")
        tag = png_bytes[pos + 4:pos + 8]
        if pos + 12 + length > len(png_bytes):
            break
        if tag == b"iCCP":
            name, _, payload = png_bytes[pos + 8:pos + 8 + length].partition(b"\0")
            if not payload.startswith(b"\0"):
                return "none"
            icc = zlib.decompress(payload[1:])
            return (icc_description(icc) or name.decode("latin1")).strip().lower()
        if tag == b"sRGB":
            return "srgb"
        if tag == b"IEND":
            break
        pos += 12 + length
    return "none"


def profile_converter(name):
    normalized = " ".join(name.lower().replace("-", " ").split())
    return p3_to_srgb if normalized in ("display p3", "display p3.icc") else None


def compare_rect(grab, stride_px, rect, expected_rgba, tol=0, convert=None):
    """Compare every pixel of `rect` against the expected RGBA bytes.

    `convert` maps a grabbed (r, g, b) triple to sRGB (macOS captures may be
    color managed). Returns total pixels, mismatch count and up to ten samples, the maximum
    channel difference found, and the four corner colors as grabbed.
    """
    x0, y0, x1, y1 = rect
    w = x1 - x0
    total = w * (y1 - y0)
    if (not (0 <= x0 < x1 <= stride_px and 0 <= y0 < y1)
            or y1 * stride_px * 3 > len(grab) or len(expected_rgba) != total * 4):
        raise ValueError("invalid comparison bounds")
    bad_count = 0
    bad = []
    max_diff = 0
    for y in range(y0, y1):
        if convert is None:
            # Exact rows dominate on X11. Compare all channels in bulk.
            start = (y * stride_px + x0) * 3
            row = grab[start:start + w * 3]
            offset = (y - y0) * w * 4
            ref = expected_rgba[offset:offset + w * 4]
            if all(row[c::3] == ref[c::4] for c in range(3)) and ref[3::4] == b"\xff" * w:
                continue
        for x in range(x0, x1):
            r, g, b = pixel_at(grab, stride_px, x, y)
            if convert is not None:
                r, g, b = convert(r, g, b)
            o = ((y - y0) * w + (x - x0)) * 4
            d = max(abs(r - expected_rgba[o]), abs(g - expected_rgba[o + 1]),
                    abs(b - expected_rgba[o + 2]), 255 - expected_rgba[o + 3])
            max_diff = max(max_diff, d)
            if d > tol:
                bad_count += 1
                if len(bad) < MAX_REPORTED:
                    bad.append({"x": x, "y": y, "expected": list(expected_rgba[o:o + 3]),
                                "observed": [r, g, b]})
    corners = {}
    for name, cx, cy in (("tl", x0, y0), ("tr", x1 - 1, y0), ("bl", x0, y1 - 1), ("br", x1 - 1, y1 - 1)):
        c = pixel_at(grab, stride_px, cx, cy)
        corners[name] = list(convert(*c) if convert else c)
    return {"total": total, "bad_count": bad_count, "bad": bad, "max_diff": max_diff,
            "corners": corners, "matches": not bad_count and max_diff <= tol}


def expected_page_rect(w_pt, h_pt, scale_milli, titlebar_milli=0):
    """The image area's device rectangle the probe computes itself: pad 16 pt,
    field 32 pt and gap 12 pt above it, plus the title bar inset in points."""
    # The layout floors the available size in logical points, then rounds
    # each device coordinate half up. The inset is already in logical points.
    def device(milli):
        return (milli * scale_milli + 500000) // 1000000

    width = max(1, w_pt - 32)
    height = max(1, (h_pt * 1000 - 76000 - titlebar_milli) // 1000)
    return [device(16000), device(60000 + titlebar_milli),
            device(width * 1000), device(height * 1000)]


def corner_case(expected_rgba, w):
    """The S2 corner colors from expected bytes, for the report (E00-REQ-09)."""
    h = len(expected_rgba) // (w * 4)
    return {
        "tl": list(expected_rgba[0:3]),
        "tr": list(expected_rgba[(w - 1) * 4:(w - 1) * 4 + 3]),
        "bl": list(expected_rgba[(h - 1) * w * 4:(h - 1) * w * 4 + 3]),
        "br": list(expected_rgba[((h - 1) * w + w - 1) * 4:((h - 1) * w + w - 1) * 4 + 3]),
    }


# ---------------------------------------------------------------------------
# Event schema


def _count(value):
    return type(value) is int and value >= 0


def _rect(value):
    return isinstance(value, list) and len(value) == 4 and all(map(_count, value))


def _counters(value):
    return (isinstance(value, dict)
            and set(value) == {"copies", "live_bytes", "peak_bytes", "pool_bytes",
                               "peak_pool_bytes", "allocations", "reuses", "buffers"}
            and all(_count(v) for v in value.values()))


def _held(value):
    return (isinstance(value, list)
            and all(isinstance(pair, list) and len(pair) == 2 and all(map(_count, pair))
                    for pair in value))


FRAME_EVENT_KEYS = {
    "event": lambda v: v in ("open", "present", "rejected", "held", "released", "close"),
    "action": lambda v: v in ("open", "pixel", "sample", "resize", "bad", "hold",
                              "replay", "release", "quit"),
    "reason": lambda v: v in ("", "none", "empty", "too_large", "bad_stride", "short_buffer",
                              "not_opaque", "upload_failed", "closed", "display_lost"),
    "t_ms": _count,
    "rect": _rect,
    "scale_milli": _count,
    "titlebar_milli": _count,
    "frame_id": _count,
    "frame_sha": _count,
    "upload_us": _count,
    "resize_us": _count,
    "counters": _counters,
    "held": _held,
}

FRAME_EVENT_SET = set(FRAME_EVENT_KEYS)


def parse_frame_event(line):
    """One app stdout line as a dict, or None when it is not a frame event."""
    obj = window_checks.parse_event_line(line)
    if not obj or set(obj) != FRAME_EVENT_SET:
        return None
    return obj if all(check(obj[key]) for key, check in FRAME_EVENT_KEYS.items()) else None


def event_leaks(lines):
    """Every stdout line must be a well formed frame event; nothing else."""
    return [line for line in lines if parse_frame_event(line) is None]
