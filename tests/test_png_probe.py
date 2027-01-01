"""Unit tests for tools/pngread.py and the E00-S5 comparison (E00-REQ-12).

The PNG bytes used here are built by a tiny pure-Python encoder in this
file, so the decoder is checked against something that is neither Blood nor
itself. The probe's classification of flipped rows, swapped channels and
wrong alpha is tested against the hand written fixtures.
"""

import shlex
import struct
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import pngread  # noqa: E402
from png_probe import (  # noqa: E402
    ALPHA,
    REFERENCE,
    compare_pixels,
    decode_and_compare,
    file_case,
    is_network_line,
    load_fixture,
    minimal_env,
)

SIGNATURE = bytes([137, 80, 78, 71, 13, 10, 26, 10])


def chunk(ctype, body):
    return (
        struct.pack(">I", len(body)) + ctype + body + struct.pack(">I", zlib.crc32(ctype + body) & 0xFFFFFFFF)
    )


def apply_filter(ftype, cur, prev, bpp):
    out = bytearray(len(cur))
    for i in range(len(cur)):
        left = cur[i - bpp] if i >= bpp else 0
        up = prev[i]
        ul = prev[i - bpp] if i >= bpp else 0
        if ftype == 0:
            out[i] = cur[i]
        elif ftype == 1:
            out[i] = (cur[i] - left) & 0xFF
        elif ftype == 2:
            out[i] = (cur[i] - up) & 0xFF
        elif ftype == 3:
            out[i] = (cur[i] - ((left + up) >> 1)) & 0xFF
        elif ftype == 4:
            p = left + up - ul
            pa, pb, pc = abs(p - left), abs(p - up), abs(p - ul)
            if pa <= pb and pa <= pc:
                pred = left
            elif pb <= pc:
                pred = up
            else:
                pred = ul
            out[i] = (cur[i] - pred) & 0xFF
        else:
            raise ValueError(ftype)
    return bytes(out)


def build_png(width, height, rows, channels=4, filters=None, idat_override=None):
    """rows: per-row tuples; channels 4 = RGBA, 3 = RGB (alpha dropped)."""
    raw = bytearray()
    prev = bytes(width * channels)
    for y, row in enumerate(rows):
        ftype = filters[y] if filters else 0
        flat = bytes(b for px in row for b in px[:channels])
        raw.append(ftype)
        raw += apply_filter(ftype, flat, prev, channels)
        prev = flat
    idat = idat_override if idat_override is not None else zlib.compress(bytes(raw))
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6 if channels == 4 else 2, 0, 0, 0)
    return SIGNATURE + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def fixture_rows(fixture):
    return [
        [tuple(int(c[i : i + 2], 16) for i in range(0, 8, 2)) for c in row] for row in fixture["rows"]
    ]


class PngreadTestCase(unittest.TestCase):
    def test_round_trip_rgba(self):
        rows = [[(255, 0, 0, 0), (0, 255, 0, 1)], [(0, 0, 255, 128), (255, 255, 255, 255)]]
        width, height, decoded = pngread.decode(build_png(2, 2, rows))
        self.assertEqual((width, height), (2, 2))
        self.assertEqual(decoded, rows)

    def test_rgb_gets_full_alpha(self):
        rows = [[(1, 2, 3), (4, 5, 6)]]
        _, _, decoded = pngread.decode(build_png(2, 1, rows, channels=3))
        self.assertEqual(decoded, [[(1, 2, 3, 255), (4, 5, 6, 255)]])

    def test_all_five_filters(self):
        rows = fixture_rows(load_fixture(ALPHA))
        width, height, decoded = pngread.decode(
            build_png(2, 2, rows, filters=[0, 1]),  # per-row filters exercised below
        )
        self.assertEqual(decoded, rows)
        for ftype in range(5):
            _, _, decoded = pngread.decode(build_png(2, 2, rows, filters=[ftype, (ftype + 1) % 5]))
            self.assertEqual(decoded, rows, f"filters {ftype},{(ftype + 1) % 5}")

    def test_bad_crc_is_rejected(self):
        rows = [[(0, 0, 0, 255)]]
        data = bytearray(build_png(1, 1, rows))
        crc_at = 8 + 8 + 13  # IHDR: length, type, body, then its CRC
        data[crc_at] ^= 0xFF
        with self.assertRaises(pngread.PngError):
            pngread.decode(bytes(data))

    def test_wrong_pixel_size_is_rejected(self):
        rows = [[(0, 0, 0, 255)] * 2] * 2
        short = zlib.compress(b"\x00" * (2 * 4 + 1))  # one row short
        with self.assertRaises(pngread.PngError):
            pngread.decode(build_png(2, 2, rows, idat_override=short))
        long = zlib.compress(b"\x00" * (3 * (2 * 4 + 1)))
        with self.assertRaises(pngread.PngError):
            pngread.decode(build_png(2, 2, rows, idat_override=long))

    def test_non_png_input_is_rejected(self):
        with self.assertRaises(pngread.PngError):
            pngread.decode(b"not a png at all")

    def test_unsupported_layouts_are_rejected(self):
        rows = [[(0, 0, 0, 255)]]
        data = bytearray(build_png(1, 1, rows))
        data[8 + 8 + 3] = 16  # IHDR bit depth byte
        with self.assertRaises(pngread.PngError):
            pngread.decode(bytes(data))
        data = bytearray(build_png(1, 1, rows))
        data[8 + 8 + 12] = 1  # IHDR interlace byte
        with self.assertRaises(pngread.PngError):
            pngread.decode(bytes(data))
        data = bytearray(build_png(1, 1, rows))
        data[8 + 8 + 4] = 3  # IHDR color type byte (indexed)
        with self.assertRaises(pngread.PngError):
            pngread.decode(bytes(data))


class CompareTestCase(unittest.TestCase):
    def setUp(self):
        self.reference = load_fixture(REFERENCE)
        self.alpha = load_fixture(ALPHA)

    def test_matching_rows_pass(self):
        rows = fixture_rows(self.reference)
        self.assertEqual(compare_pixels(rows, 2, 2, self.reference), [])
        rows = fixture_rows(self.alpha)
        self.assertEqual(compare_pixels(rows, 2, 2, self.alpha), [])

    def test_dimension_difference_is_reported(self):
        rows = fixture_rows(self.reference)
        problems = compare_pixels(rows + rows, 2, 4, self.reference)
        self.assertEqual(len(problems), 1)
        self.assertEqual(problems[0]["kind"], "dimensions")
        self.assertEqual(problems[0]["observed"], "2x4")

    def test_flipped_rows_are_reported_as_orientation(self):
        rows = fixture_rows(self.reference)[::-1]
        problems = compare_pixels(rows, 2, 2, self.reference)
        self.assertEqual(len(problems), 1)
        self.assertEqual(problems[0]["kind"], "orientation")

    def test_swapped_channels_are_reported_with_the_permutation(self):
        rows = [[(g, r, b, a) for (r, g, b, a) in row] for row in fixture_rows(self.alpha)]
        problems = compare_pixels(rows, 2, 2, self.alpha)
        self.assertEqual(len(problems), 1)
        self.assertEqual(problems[0]["kind"], "channels")
        self.assertEqual(problems[0]["permutation"], [1, 0, 2, 3])

    def test_wrong_alpha_is_reported_separately(self):
        rows = [[(r, g, b, 9) for (r, g, b, _) in row] for row in fixture_rows(self.alpha)]
        problems = compare_pixels(rows, 2, 2, self.alpha)
        self.assertEqual(len(problems), 1)
        self.assertEqual(problems[0]["kind"], "alpha")

    def test_plain_pixel_difference_is_reported_with_position(self):
        rows = fixture_rows(self.reference)
        rows[1][1] = (254, 255, 255, 255)
        problems = compare_pixels(rows, 2, 2, self.reference)
        self.assertEqual(len(problems), 1)
        self.assertEqual(problems[0]["kind"], "pixels")
        self.assertEqual((problems[0]["row"], problems[0]["column"]), (1, 1))

    def test_decode_errors_count_as_problems(self):
        problems = decode_and_compare(b"garbage", self.reference, "t")
        self.assertEqual(len(problems), 1)
        self.assertEqual(problems[0]["kind"], "decode")


class NetworkLineTestCase(unittest.TestCase):
    def test_counts_network_syscalls_including_socketpair_family(self):
        for line in [
            "1234  socket(AF_UNIX, SOCK_STREAM, 0) = 3",
            "1234  socketpair(AF_UNIX, SOCK_STREAM, 0, [3, 4]) = 0",
            "1234  getsockname(3, {sa_family=AF_UNIX}, [110->2]) = 2",
            "1234  setsockopt(3, SOL_SOCKET, SO_SNDBUF, [8192], 4) = 0",
            "1234  connect(3, {sa_family=AF_INET, ...}, 16) = 0",
            "<... socket resumed>) = 3",
        ]:
            self.assertTrue(is_network_line(line), line)

    def test_ignores_control_and_signal_lines(self):
        for line in [
            "+++ exited with 0 +++",
            "1234  +++ killed by SIGKILL +++",
            "--- SIGCHLD {si_signo=SIGCHLD, si_code=CLD_EXITED} ---",
            "1234  --- SIGCHLD {si_signo=SIGCHLD, si_code=CLD_EXITED} ---",
            "strace: Process 1234 attached",
        ]:
            self.assertFalse(is_network_line(line), line)


class FileCaseTestCase(unittest.TestCase):
    def test_missing_target_after_exit_zero_is_a_problem(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "fake-headless"
            fake.write_text("#!/bin/sh\nexit 0\n")
            fake.chmod(0o755)
            cases = []
            ok, _ = file_case(fake, minimal_env(), ALPHA, "fake-file-case", cases)
            self.assertFalse(ok)
            self.assertEqual(cases[0]["outcome"], "failed")
            self.assertIn("missing", cases[0]["observed"])

    def test_real_cli_still_passes_file_case(self):
        with tempfile.TemporaryDirectory() as tmp:
            png_path = Path(tmp) / "alpha.png"
            png_path.write_bytes(build_png(2, 2, fixture_rows(load_fixture(ALPHA))))
            fake = Path(tmp) / "fake-headless-writer"
            fake.write_text(f"#!/bin/sh\ncat {shlex.quote(str(png_path))} > \"$2\"\n")
            fake.chmod(0o755)
            cases = []
            ok, _ = file_case(fake, minimal_env(), ALPHA, "fake-writer-file-case", cases)
            self.assertTrue(ok)
            self.assertEqual(cases[0]["outcome"], "passed")


if __name__ == "__main__":
    unittest.main()
