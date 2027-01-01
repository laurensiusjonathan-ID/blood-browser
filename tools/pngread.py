"""Independent PNG decoder for the E00-S5 checker.

Standard library only (zlib, struct): it must not use Blood code, so an
encoder bug cannot hide behind a shared implementation. It understands
exactly what the probe writes and nothing more: 8-bit, non-interlaced RGB
and RGBA, any of the five scanline filters, CRCs always verified.
"""

import struct
import zlib

SIGNATURE = bytes([137, 80, 78, 71, 13, 10, 26, 10])
CHANNELS = {2: 3, 6: 4}  # color type -> samples per pixel


class PngError(ValueError):
    """The bytes are not a PNG this decoder accepts."""


def _paeth(a, b, c):
    p = a + b - c
    pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _chunks(data):
    """Yield (type, body) for each chunk, verifying lengths and CRCs."""
    if len(data) < 8 or data[:8] != SIGNATURE:
        raise PngError("not a PNG signature")
    pos = 8
    while pos < len(data):
        if pos + 8 > len(data):
            raise PngError("truncated chunk header")
        (length,) = struct.unpack(">I", data[pos : pos + 4])
        ctype = data[pos + 4 : pos + 8]
        end = pos + 8 + length
        if length > 0x7FFFFFFF or end + 4 > len(data):
            raise PngError(f"chunk {ctype!r} overruns the file")
        body = data[pos + 8 : end]
        (crc,) = struct.unpack(">I", data[end : end + 4])
        if zlib.crc32(ctype + body) & 0xFFFFFFFF != crc:
            raise PngError(f"bad CRC in chunk {ctype.decode('ascii', 'replace')!r}")
        pos = end + 4
        if ctype == b"IEND":
            if length:
                raise PngError("IEND must be empty")
            if pos != len(data):
                raise PngError("trailing bytes after IEND")
            return
        yield ctype.decode("ascii", "replace"), body
    raise PngError("missing IEND")


def decode(data):
    """Decode 8-bit RGB or RGBA, non-interlaced PNG bytes.

    Returns (width, height, rows); rows[y][x] is an (r, g, b, a) tuple of
    ints, alpha 255 for RGB sources. Raises PngError on anything else.
    """
    width = height = None
    channels = None
    idat = bytearray()
    seen_ihdr = False
    for ctype, body in _chunks(data):
        if seen_ihdr == (ctype == "IHDR"):
            raise PngError("IHDR must be the first chunk and appear once")
        if ctype == "IHDR":
            if len(body) != 13:
                raise PngError("IHDR must be 13 bytes")
            width, height, depth, color, comp, filt, interlace = struct.unpack(
                ">IIBBBBB", body
            )
            if width == 0 or height == 0:
                raise PngError("empty image")
            if depth != 8:
                raise PngError(f"unsupported bit depth {depth}")
            if color not in CHANNELS:
                raise PngError(f"unsupported color type {color}")
            if comp != 0 or filt != 0:
                raise PngError("unsupported compression or filter method")
            if interlace != 0:
                raise PngError("interlaced PNG is not supported")
            channels = CHANNELS[color]
            seen_ihdr = True
        elif ctype == "IDAT":
            idat += body
        elif ctype[:1].isupper():
            raise PngError(f"unsupported critical chunk {ctype!r}")
    if not seen_ihdr or width is None or channels is None:
        raise PngError("missing IHDR")
    if not idat:
        raise PngError("missing IDAT")
    stride = width * channels
    size = (stride + 1) * height
    stream = zlib.decompressobj()
    try:
        raw = stream.decompress(bytes(idat), size + 1)
    except zlib.error as e:
        raise PngError(f"bad zlib stream: {e}") from None
    if len(raw) != size:
        raise PngError(f"pixel data is {len(raw)} bytes or more, expected {size}")
    if not stream.eof or stream.unused_data:
        raise PngError("IDAT holds an incomplete stream or extra bytes")

    rows = []
    prev = bytes(stride)
    for y in range(height):
        ftype = raw[y * (stride + 1)]
        line = bytearray(raw[y * (stride + 1) + 1 : (y + 1) * (stride + 1)])
        if ftype == 1:  # Sub
            for i in range(channels, stride):
                line[i] = (line[i] + line[i - channels]) & 0xFF
        elif ftype == 2:  # Up
            for i in range(stride):
                line[i] = (line[i] + prev[i]) & 0xFF
        elif ftype == 3:  # Average
            for i in range(stride):
                left = line[i - channels] if i >= channels else 0
                line[i] = (line[i] + ((left + prev[i]) >> 1)) & 0xFF
        elif ftype == 4:  # Paeth
            for i in range(stride):
                left = line[i - channels] if i >= channels else 0
                ul = prev[i - channels] if i >= channels else 0
                line[i] = (line[i] + _paeth(left, prev[i], ul)) & 0xFF
        elif ftype != 0:
            raise PngError(f"unknown filter type {ftype} on row {y}")
        prev = bytes(line)
        row = []
        for x in range(width):
            o = x * channels
            if channels == 3:
                row.append((line[o], line[o + 1], line[o + 2], 255))
            else:
                row.append((line[o], line[o + 1], line[o + 2], line[o + 3]))
        rows.append(row)
    return width, height, rows


def decode_file(path):
    with open(path, "rb") as f:
        return decode(f.read())
