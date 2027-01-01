"""Unit tests for tools/pngread.py and the E00-S5 comparison (E00-REQ-12).

The PNG bytes used here are built by a tiny pure-Python encoder in this
file, so the decoder is checked against something that is neither Blood nor
itself. The probe's classification of flipped rows, swapped channels and
wrong alpha is tested against the hand written fixtures.
"""

import contextlib
import io
import json
import os
import shlex
import signal
import struct
import sys
import tempfile
import unittest
import zlib
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import common
import png_probe as probe
import verify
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


class RegressionTest(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        self.report = self.root / "png.json"
        self.rows = fixture_rows(load_fixture(REFERENCE))
        self.png = build_png(2, 2, self.rows)

    def fake(self, data):
        path = self.root / "fake"
        path.write_text(f"#!{sys.executable}\nimport sys\nsys.stdout.buffer.write({data!r})\n")
        path.chmod(0o755)
        return path

    def test_trailing_text_and_missing_or_invalid_iend(self):
        for data in (self.png + b"debug\n", self.png + b"\0", self.png[:-12],
                     self.png[:-12] + chunk(b"IEND", b"x"), self.png[:-1], self.png[:-8]):
            with self.subTest(length=len(data)):
                cases = []
                probe.timed_case(self.fake(data), minimal_env(), (), REFERENCE, 1, "bad", cases)
                self.assertEqual(cases[0]["outcome"], "failed")
                with self.assertRaises(pngread.PngError):
                    pngread.decode(data)

    def test_extra_data_inside_a_well_formed_file_is_rejected(self):
        ihdr = self.png[8:33]
        pixels = zlib.decompress(self.png[41:-16])
        other = chunk(b"IHDR", struct.pack(">IIBBBBB", 4, 1, 8, 6, 0, 0, 0))
        for name, data in [
            ("bytes after the stream", build_png(2, 2, self.rows, idat_override=zlib.compress(pixels) + b"x")),
            ("missing stream trailer", build_png(2, 2, self.rows, idat_override=zlib.compress(pixels)[:-4])),
            ("extra pixels", build_png(2, 2, self.rows, idat_override=zlib.compress(pixels + b"x"))),
            ("second IHDR", self.png[:33] + other + self.png[33:]),
            ("repeated IHDR", self.png[:33] + ihdr + self.png[33:]),
            ("chunk before IHDR", self.png[:8] + chunk(b"tEXt", b"a\0b") + self.png[8:]),
            ("unknown critical chunk", self.png[:33] + chunk(b"ABCD", b"") + self.png[33:]),
        ]:
            with self.subTest(name=name), self.assertRaises(pngread.PngError):
                pngread.decode(data)
        self.assertEqual(pngread.decode(self.png)[2], self.rows)

    def test_exit_problem_keeps_the_cli_diagnostic(self):
        path = self.root / "fake"
        path.write_text("#!/bin/sh\necho 'headless: reason' >&2\nexit 3\n")
        path.chmod(0o755)
        cases = []
        probe.timed_case(path, minimal_env(), (), REFERENCE, 1, "exit", cases)
        probe.file_case(path, minimal_env(), REFERENCE, "file", cases)
        for case in cases:
            self.assertIn("headless: reason", str(case["observed"]))

    def test_sigterm_during_the_probe_raises_so_the_cli_is_killed(self):
        previous = {n: signal.getsignal(n) for n in (signal.SIGTERM, signal.SIGHUP)}
        pid_file = self.root / "pid"

        def unhandled(_number, _frame):
            raise AssertionError("the probe did not install its own handler")

        try:
            for number in previous:
                signal.signal(number, unhandled)

            def check(_path):
                code = "import os,sys,time;open(sys.argv[1],'w').write(str(os.getpid()));" \
                    "os.kill(os.getppid(),15);time.sleep(20)"
                probe.run_once([sys.executable, "-c", code, pid_file], minimal_env())

            with mock.patch.object(probe, "run_check", side_effect=check), self.assertRaises(SystemExit):
                probe.main(["--out", str(self.report)])
        finally:
            for number, handler in previous.items():
                signal.signal(number, handler)
        with self.assertRaises(ProcessLookupError):
            os.kill(int(pid_file.read_text()), 0)

    def test_transposed_reference_reports_both_candidates(self):
        data = build_png(2, 2, list(zip(*self.rows)))
        cases = []
        probe.timed_case(self.fake(data), minimal_env(), (), REFERENCE, 1, "transpose", cases)
        self.assertEqual(cases[0]["outcome"], "failed")
        self.assertEqual(decode_and_compare(data, load_fixture(REFERENCE), "t"), [
            {"kind": "orientation", "observed": "transpose", "also_matches": "channels [0, 2, 1, 3]"}
        ])
        self.assertIn("transpose", str(cases[0]["observed"]))

    def test_rectangular_orientations(self):
        fixture = {"width": 3, "height": 2, "rows": [
            ["010000ff", "020000ff", "030000ff"], ["040000ff", "050000ff", "060000ff"],
        ]}
        for name, indices in [
            ("flip vertical", [[4, 5, 6], [1, 2, 3]]),
            ("flip horizontal", [[3, 2, 1], [6, 5, 4]]),
            ("rotate 180", [[6, 5, 4], [3, 2, 1]]),
            ("transpose", [[1, 4], [2, 5], [3, 6]]),
            ("rotate 90", [[4, 1], [5, 2], [6, 3]]),
            ("rotate 270", [[3, 6], [2, 5], [1, 4]]),
            ("transpose along the other diagonal", [[6, 3], [5, 2], [4, 1]]),
        ]:
            with self.subTest(name=name):
                rows = [[(i, 0, 0, 255) for i in row] for row in indices]
                self.assertEqual(compare_pixels(rows, len(rows[0]), len(rows), fixture),
                                 [{"kind": "orientation", "observed": name}])

    def test_overall(self):
        for outcomes, expected in [
            ([], "failed"), (["passed", "not_applicable"], "passed"),
            (["not_applicable"], "untested"), (["untested", "passed"], "untested"), (["untested", "failed"], "failed"),
        ]:
            self.assertEqual(common.overall([{"outcome": o} for o in outcomes]), expected)

    def test_verify_marks_untested_and_keeps_running(self):
        def step(code):
            return verify.tool_step(lambda report: code, "x.json")

        steps = [("png", step(3)), ("good", step(0)), ("bad", step(2))]
        with mock.patch.object(verify, "STEPS", steps), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(verify.main(["--out", str(self.root)]), 1)
        self.assertRegex(out.getvalue(), r"^UNTESTED png \(\d+\)\nok good \(\d+\)\nFAIL bad \(\d+\)\n$")
        with mock.patch.object(verify, "STEPS", steps[:1]), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(verify.main(["--out", str(self.root)]), 1)

    def test_old_report_gone_before_fixture_error(self):
        self.report.write_text('{"outcome":"passed"}')
        with mock.patch.object(common, "compiler_path"), mock.patch.object(probe, "build_release"), \
                mock.patch.object(probe, "measure_floor"), mock.patch.object(probe, "load_fixture", side_effect=ValueError):
            with self.assertRaises(ValueError):
                probe.run_check(self.report)
            self.assertFalse(self.report.exists())
            self.report.write_text('{"outcome":"passed"}')
            self.assertEqual(probe.main(["--out", str(self.report)]), 1)
            self.assertFalse(self.report.exists())

    def test_main_removes_partial_report_after_crash(self):
        def crash(path):
            path.write_text("partial")
            raise ValueError

        with mock.patch.object(probe, "run_check", side_effect=crash):
            self.assertEqual(probe.main(["--out", str(self.report)]), 1)
        self.assertFalse(self.report.exists())

    def test_perf_needs_all_matching_numbers(self):
        durations = [{"matched": True, "duration_s": 0.123}] * probe.RUNS
        memory = [{"matched": True, "peak_rss_bytes": 123}] * probe.RUNS
        self.assertEqual(probe.perf_outcome(durations, memory, "m"), "passed")
        self.assertEqual(probe.perf_outcome(durations, [], None), "untested")
        for d, m in [(durations[:-1], memory), (durations, memory + memory[:1]),
                     (durations, memory[:-1] + [{"matched": False, "peak_rss_bytes": 123}]),
                     (durations, memory[:-1] + [{"matched": True, "peak_rss_bytes": None}]),
                     (durations[:-1] + [{"matched": True, "duration_s": None}], memory)]:
            self.assertEqual(probe.perf_outcome(d, m, "m"), "failed")

    def fake_probe(self, mac=False, fail=False):
        # The real probe reads its scripts from an otherwise empty PATH.
        alpha = build_png(2, 2, fixture_rows(load_fixture(ALPHA)))
        binary = self.fake(self.png)
        binary.write_text(f"""#!{sys.executable}
import os, sys
from pathlib import Path
if {fail}:
    sys.exit(1)
if 'DYLD_PRINT_LIBRARIES' in os.environ:
    print('dyld[7]: <AB-12> /usr/lib/libSystem.B.dylib', file=sys.stderr)
target = sys.argv[2]
data = {alpha!r} if 'alpha' in sys.argv else {self.png!r}
if target == '-':
    sys.stdout.buffer.write(data)
elif Path(target).name == 'probe.png':
    Path(target).write_bytes(data)
else:
    print('headless: write_failed', file=sys.stderr)
    sys.exit(1)
""")
        tool = self.root / ("otool" if mac else "ldd")
        tool.write_text('#!/bin/sh\necho "$2:"\necho /usr/lib/libSystem.B.dylib\n' if mac else
                        "#!/bin/sh\necho 'libc.so.6 => /lib/libc.so.6 (0xabc)'\n")
        tool.chmod(0o755)
        if mac:
            # Stands in for the C compiler and for the empty program it would build.
            cc = self.root / "cc"
            cc.write_text("#!/bin/sh\nprintf '%s\\n' '#!/bin/sh' "
                          "'echo \"dyld[7]: <AB-12> /usr/lib/libSystem.B.dylib\" >&2' > \"$3\"\n"
                          "/bin/chmod 755 \"$3\"\n")
            cc.chmod(0o755)
        patch = self.stack.enter_context
        patch(mock.patch.dict(os.environ, PATH=str(self.root)))
        patch(mock.patch.object(common, "os_key", return_value="macos" if mac else "linux"))
        patch(mock.patch.object(common, "compiler_path", return_value=binary))
        patch(mock.patch.object(common, "ROOT", self.root))
        patch(mock.patch.object(probe, "BINARY", binary))
        patch(mock.patch.object(probe, "build_release", return_value=True))
        patch(mock.patch.object(probe, "RUNS", 1))
        patch(mock.patch.object(os, "geteuid", return_value=1000))
        if mac:
            # Simulate sandbox-exec on Linux without making a network call.
            patch(mock.patch.object(Path, "is_file", return_value=True))
            original = probe.run_once

            def emulate(argv, env, *args):
                if argv[0] == "/usr/bin/sandbox-exec":
                    self.assertIn("(deny network*)", argv[2])
                    argv = argv[3:]
                return original(argv, env, *args)

            for owner in {probe, sys.modules[probe.network_case.__module__]}:
                patch(mock.patch.object(owner, "run_once", side_effect=emulate))
            patch(mock.patch.object(probe, "memory_self_check", return_value=True))
        status = probe.run_check(self.report)
        report = json.loads(self.report.read_text())
        return status, report["outcome"], {case["id"]: case for case in report["cases"]}

    def test_missing_time_and_strace_are_untested(self):
        code, outcome, cases = self.fake_probe()
        self.assertEqual((code, outcome), (3, "untested"))
        for name in ("no-network", "no-dri-open", "memory-method-independent-of-harness",
                     "memory-no_display", "memory-no_gpu_driver", "perf-no_display", "perf-no_gpu_driver"):
            self.assertEqual(cases[name]["outcome"], "untested", name)

    def test_bad_cli_fails_perf_even_without_memory_tool(self):
        code, outcome, cases = self.fake_probe(fail=True)
        self.assertEqual((code, outcome), (1, "failed"))
        for name in ("perf-no_display", "perf-no_gpu_driver"):
            self.assertEqual(cases[name]["outcome"], "failed")

    def test_macos_claim_is_limited_to_network_denial(self):
        code, outcome, cases = self.fake_probe(mac=True)
        self.assertEqual((code, outcome), (0, "passed"))
        self.assertIn("works with the network denied", cases["no-network"]["expected"])
        self.assertIn("ignored attempt would not be seen", str(cases["no-network"]["observed"]))
        self.assertIn("a failed load", str(cases["runtime-libraries"]["observed"]))


if __name__ == "__main__":
    unittest.main()
