"""Pure screenshot and event checks for the native window probe."""

import json
import math
import struct
import zlib
from collections import Counter
from pathlib import Path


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


def field_ink(rgb, width, rect, px_per_pt):
    """Return field-relative ink columns, excluding borders and the blinking caret."""
    inset = round(INK_INSET_PT * px_per_pt)
    x0, y0, x1, y1 = rect[0] + inset, rect[1] + inset, rect[2] - inset, rect[3] - inset
    pixels = {
        (x, y): rgb[(y * width + x) * 3:(y * width + x) * 3 + 3]
        for y in range(y0, y1) for x in range(x0, x1)
    }
    columns = {}
    if pixels:
        background = Counter(pixels.values()).most_common(1)[0][0]
        for (x, y), p in pixels.items():
            if max(abs(a - b) for a, b in zip(p, background)) > INK_MIN_DELTA:
                columns.setdefault(x - x0, []).append(y - y0)
    # The 16 pt caret can intersect the glyph. Remove tall solid columns
    # wherever they occur, including in the middle of the wider character.
    return {x: ys for x, ys in columns.items()
            if len(ys) < round(14 * px_per_pt) or ys[-1] - ys[0] + 1 != len(ys)}


def ink_columns(rgb, width, rect, px_per_pt):
    return len(field_ink(rgb, width, rect, px_per_pt))


def check_resize(rgb, width, rect, scale, typed):
    """A resized field retains its glyph and ends before the right margin."""
    resized = field_ink(rgb, width, rect, scale)
    # If the old frame was clipped to the smaller window, both samples
    # still lie inside the old field.
    _, top, right, bottom = rect
    margin = round(8 * scale)
    mid = (top + bottom) // 2
    inside = 3 * (mid * width + right - margin)
    outside = 3 * (mid * width + right + margin)
    edge = rgb[inside:inside + 3] != rgb[outside:outside + 3]
    # A blinking caret can obscure some columns of the wider glyph.
    common = typed.keys() & resized.keys()
    matches = (len(common) > caret_limit(scale)
               and len(typed.keys() ^ resized.keys()) <= caret_limit(scale)
               and all(typed[x] == resized[x] for x in common))
    return len(resized), edge and matches


def glyph_height(columns):
    rows = [y for column in columns for y in column]
    return max(rows) - min(rows) + 1 if rows else 0


def typed_characters_differ(cases, glyphs):
    runs = [c["outcome"] for c in cases if c["id"] in ("window_open", "window_reopen")]
    observed = {}
    outcome = "failed"
    if "untested" in runs and "failed" not in runs:
        outcome = "untested"
        observed["untested_reason"] = "native typing or capture unavailable"
    elif runs == ["passed", "passed"]:
        # Crop away all empty columns outside each glyph, preserving gaps.
        def crop(ink):
            return [ink.get(x, []) for x in range(min(ink), max(ink) + 1)] if ink else []

        first, second = (crop(glyphs[tag]) for tag in ("open", "reopen"))
        # A lower-case w is also wider than a; only the capital is taller too.
        heights = [glyph_height(ink) for ink in (first, second)]
        observed = {"open_width": len(first), "reopen_width": len(second),
                    "open_height": heights[0], "reopen_height": heights[1],
                    "different": first != second}
        if first and len(second) > len(first) and heights[1] > heights[0]:
            outcome = "passed"
    else:
        observed["error"] = "both window runs must pass"
    return {"id": "typed_characters_differ", "requirement": "E00-REQ-05",
            "expected": "different glyphs with wider and taller ink on reopen",
            "observed": observed, "outcome": outcome}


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


def _count(value):
    return type(value) is int and value >= 0


# Every key an event may have, with a check of its value: text never passes.
EVENT_KEYS = {
    "open": {"w": _count, "h": _count, "scale_milli": _count},
    "first_frame": {
        "focused": lambda v: type(v) is bool,
        "gpu_us": _count,
        "field_pt": lambda v: isinstance(v, list) and len(v) == 4 and all(map(_count, v)),
    },
    "first_char": {"len": _count},
    "resize": {"w": _count, "h": _count, "scale_milli": _count},
    "close": {"reason": lambda v: v in ("closed", "display_lost")},
}


# The ui library and, without a GPU, Mesa write these to stderr. The report never keeps their text.
LIBRARY_PREFIXES = ("ui ", "libEGL warning: ")


def event_is_safe(line):
    obj = parse_event_line(line)
    checks = EVENT_KEYS.get(obj["event"]) if obj else None
    return checks is not None and all(
        key in ("event", "t_ms") or (key in checks and checks[key](value))
        for key, value in obj.items())


def log_leaks_typed_text(lines, typed):
    """Reject unexpected output before copying anything into a report.

    After typing, the app may print only events and known library diagnostics.
    """
    leaks = []
    for line in lines:
        s = line.strip()
        if s.startswith("{"):
            bad = not event_is_safe(s)
        else:
            bad = bool(typed) and bool(s) and not s.startswith(LIBRARY_PREFIXES)
        if bad or (len(typed) > 1 and typed in line):
            leaks.append(line)
    return leaks
