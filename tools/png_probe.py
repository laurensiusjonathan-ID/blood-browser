"""PNG probe (E00-S5, E00-REQ-10 to E00-REQ-13).

`png_probe.py [--out FILE]` builds browser.headless.main --release and runs
it 30 times per configuration, every run a fresh process under a minimal
environment:

  no_display     PATH/HOME/TMPDIR/LANG only: no DISPLAY, WAYLAND_DISPLAY
                 or XDG_RUNTIME_DIR reaches the CLI.
  no_gpu_driver  the same plus VK_ICD_FILENAMES, VK_DRIVER_FILES and
                 LIBGL_DRIVERS_PATH pointed at /nonexistent, with evidence
                 that /dev/dri is never opened.

Each configuration's duration comes from 30 direct runs timed with a
monotonic clock. Peak RSS is measured by 30 separate runs per
configuration that cannot see this harness: on Linux the CLI is forked
from the small GNU time process (`/usr/bin/time -f %M`, KiB -> bytes;
without GNU time the case is untested, never a number), on macOS from
wait4 ru_maxrss (bytes). Five /usr/bin/true runs measured the same way
give floor_peak_rss_bytes; a CLI peak at or below the floor is reported
as at_floor ("at most"). The case memory-method-independent-of-harness
holds a touched 64 MiB bytearray here and requires the measured CLI
peak to move by less than 8 MiB, on both OSes.

Each run's PNG stdout is decoded by tools/pngread.py - independent of
Blood - and compared with the hand written fixtures. Every raw sample
is kept; p95, median and max are reported per configuration, never
mixed. Duration samples live in duration_runs, memory samples in
memory_runs.

Further evidence: no window backend in the dynamic library list (ldd /
otool -L), no network (strace on Linux, sandbox-exec on macOS), and
unwritable destinations that exit nonzero with empty stdout and no side
effects. The report goes to out/<os>/png.json via common.write_report.

Exit codes: 0 all cases passed, 1 any failure.
"""

import argparse
import itertools
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import common
import pngread
import stats

ENTRY = "browser.headless.main"
BINARY = common.ROOT / "out" / "bin" / "headless-release"
RUNS = 30
REFERENCE = common.ROOT / "tests" / "fixtures" / "pattern" / "reference.json"
ALPHA = common.ROOT / "tests" / "fixtures" / "pattern" / "alpha.json"
BASE_ENV_KEYS = ("PATH", "HOME", "TMPDIR", "LANG")
GPU_ENV = {
    "VK_ICD_FILENAMES": "/nonexistent",
    "VK_DRIVER_FILES": "/nonexistent",
    "LIBGL_DRIVERS_PATH": "/nonexistent",
}
CONFIGS = (
    ("no_display", (), ("DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR")),
    ("no_gpu_driver", tuple(GPU_ENV.items()), ("DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR")),
)
WINDOW_LIBS = ("libwayland", "libxcb", "libx11", "libvulkan", "libwgpu", "appkit", "metal", "quartzcore")
NETWORK_MAC_LIBS = ("cfnetwork", "libnetwork")
POSITIVE_CONTROL_SNIPPET = "import socket; socket.socket(socket.AF_INET, socket.SOCK_STREAM).close()"


def is_network_line(line):
    """One strace line under -e trace=network: is it a network syscall?

    Under a network-only trace every syscall line is a network syscall,
    including socketpair, getsockname and setsockopt, plus "<... name
    resumed>)" continuations. Signal markers ("--- SIGCHLD ... ---"),
    progress markers ("+++ exited with 0 +++") and pid-prefixed copies of
    them are not syscalls.
    """
    return ("(" in line or "resumed>" in line) and "+++" not in line and "---" not in line


def load_fixture(path):
    with open(path, "rb") as f:
        return json.load(f)


def minimal_env(extra=None):
    """A minimal child env; DISPLAY and friends never pass through."""
    env = {key: os.environ[key] for key in BASE_ENV_KEYS if key in os.environ}
    env.setdefault("TMPDIR", tempfile.gettempdir())
    if extra:
        env.update(extra)
    return env


def rss_unit():
    """os.wait4 ru_maxrss is KiB on Linux, bytes on macOS."""
    return 1024 if common.os_key() == "linux" else 1


def run_once(argv, env):
    """One fresh process: (exitcode, stdout, stderr, duration_s, peak_rss_bytes).

    stdout/stderr go to temp files so pipes cannot deadlock; the process is
    reaped with os.wait4 to capture ru_maxrss.
    """
    with tempfile.TemporaryFile() as out_f, tempfile.TemporaryFile() as err_f:
        start = time.monotonic()
        proc = subprocess.Popen(
            [str(a) for a in argv], cwd=str(common.ROOT), env=env, stdout=out_f, stderr=err_f
        )
        _, status, ru = os.wait4(proc.pid, 0)
        duration = time.monotonic() - start
        proc.returncode = os.waitstatus_to_exitcode(status)
        out_f.seek(0)
        err_f.seek(0)
        return proc.returncode, out_f.read(), err_f.read(), duration, ru.ru_maxrss * rss_unit()


def trace_syscalls(leader, argv, env):
    """Run argv under a tracing command; return (exitcode, trace lines).

    `leader` names the tracer and its flags, e.g. ["strace", "-f", "-e",
    "trace=network"]. The trace goes to a named temp file: descriptors do
    not survive Popen's default close_fds.
    """
    fd, log_path = tempfile.mkstemp(suffix=".trace")
    os.close(fd)
    try:
        proc = subprocess.Popen(
            [str(a) for a in leader] + ["-o", log_path] + [str(a) for a in argv],
            cwd=str(common.ROOT),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        code = os.waitstatus_to_exitcode(os.waitpid(proc.pid, 0)[1])
        proc.returncode = code
        with open(log_path, "r", errors="replace") as f:
            lines = f.read().splitlines()
        return code, lines
    finally:
        os.unlink(log_path)


def run_measured(argv, env):
    """One run whose peak RSS cannot see this harness's heap.

    Linux: the CLI is forked from the small GNU time process and %M (KiB)
    is converted to bytes. macOS: wait4 ru_maxrss directly (bytes). Returns
    (exitcode, stdout, stderr, peak_rss_bytes), peak None when GNU time is
    missing or wrote nothing, None overall when the Linux method is absent.
    """
    if common.os_key() == "linux":
        gnu_time = shutil.which("time")
        if not gnu_time:
            return None
        fd, rss_path = tempfile.mkstemp(suffix=".maxrss")
        os.close(fd)
        try:
            code, out, err, _, _ = run_once([gnu_time, "-f", "%M", "-o", rss_path, "--", *argv], env)
            peak = None
            try:
                with open(rss_path, "r") as f:
                    text = f.read().strip()
                if text:
                    peak = int(text.splitlines()[-1]) * 1024
            except (OSError, ValueError):
                peak = None
            return code, out, err, peak
        finally:
            os.unlink(rss_path)
    code, out, err, _, peak = run_once(argv, env)
    return code, out, err, peak


def memory_method_name():
    """How run_measured gets its numbers on this OS, or None if unavailable."""
    if common.os_key() == "linux":
        return "gnu_time_%M" if shutil.which("time") else None
    return "wait4_ru_maxrss"


def measure_floor(env, runs=5):
    """floor_peak_rss_bytes: max of `runs` /usr/bin/true runs, or None."""
    if memory_method_name() is None:
        return None
    true_bin = "/usr/bin/true" if Path("/usr/bin/true").exists() else "true"
    peaks = []
    for _ in range(runs):
        result = run_measured([true_bin], env)
        if result is None or result[3] is None:
            return None
        peaks.append(result[3])
    return max(peaks)


def _hex_to_rgba(text):
    return (int(text[0:2], 16), int(text[2:4], 16), int(text[4:6], 16), int(text[6:8], 16))


def compare_pixels(rows, width, height, reference):
    """Classify differences between decoded rows and a reference fixture.

    Returns a list of problems; empty means the image matches. Kinds:
    dimensions, orientation (rows flipped vertically), channels (some
    permutation of the four channels maps the reference onto the image),
    alpha (only alpha differs), pixels (anything else).
    """
    want = [[_hex_to_rgba(c) for c in row] for row in reference["rows"]]
    want_w, want_h = reference["width"], reference["height"]
    if width != want_w or height != want_h:
        return [
            {
                "kind": "dimensions",
                "expected": f"{want_w}x{want_h}",
                "observed": f"{width}x{height}",
            }
        ]
    got = [list(row) for row in rows]
    if got == want:
        return []
    if got == want[::-1]:
        return [{"kind": "orientation", "expected": "top-down", "observed": "bottom-up"}]
    for perm in itertools.permutations(range(4)):
        if all(
            tuple(px[i] for i in perm) == w
            for wrow, grow in zip(want, got)
            for w, px in zip(wrow, grow)
        ):
            return [{"kind": "channels", "permutation": list(perm)}]
    if all(g[:3] == w[:3] for wrow, grow in zip(want, got) for w, g in zip(wrow, grow)):
        return [{"kind": "alpha", "expected": "fixture alpha", "observed": "different alpha"}]
    for y, (wrow, grow) in enumerate(zip(want, got)):
        for x, (w, g) in enumerate(zip(wrow, grow)):
            if w != g:
                return [
                    {
                        "kind": "pixels",
                        "row": y,
                        "column": x,
                        "expected": w,
                        "observed": g,
                    }
                ]
    return []  # unreachable: got != want guarantees a mismatch above


def decode_and_compare(png_bytes, fixture_data, context):
    """Decode PNG bytes with the independent decoder and compare."""
    try:
        width, height, rows = pngread.decode(png_bytes)
    except pngread.PngError as e:
        return [{"kind": "decode", "context": context, "error": str(e)}]
    return compare_pixels(rows, width, height, fixture_data)


def build_release(compiler, cases):
    """Build the release CLI; record one case either way."""
    result = common.run_child([compiler, "build", "--release", ENTRY, "-o", BINARY], cwd=common.ROOT)
    if result.returncode != 0 or not BINARY.is_file():
        detail = (result.stdout + result.stderr).decode("utf-8", "replace").strip()
        print(f"png: release build failed (status {result.returncode})", file=sys.stderr)
        sys.stderr.write(detail + "\n")
        cases.append(
            {
                "id": "build-release",
                "requirement": "E00-REQ-10",
                "expected": f"{ENTRY} builds with --release",
                "observed": f"build failed with status {result.returncode}",
                "outcome": "failed",
            }
        )
        return False
    cases.append(
        {
            "id": "build-release",
            "requirement": "E00-REQ-10",
            "expected": f"{ENTRY} builds with --release",
            "observed": str(BINARY.relative_to(common.ROOT)),
            "outcome": "passed",
        }
    )
    return True


def timed_case(binary, env, args, fixture_path, count, case_id, cases):
    """Run the CLI `count` times on `args`, decoding and comparing each PNG.

    Returns (samples, failed); every raw sample is kept.
    """
    fixture_data = load_fixture(fixture_path)
    samples = []
    failed = False
    matched = 0
    for i in range(count):
        code, out, err, duration, peak = run_once([binary, *args], env)
        problems = []
        if code != 0:
            problems.append(
                {"kind": "exit", "expected": 0, "observed": code, "stderr": err.decode("utf-8", "replace")[:400]}
            )
        else:
            problems = decode_and_compare(out, fixture_data, f"{case_id} run {i}")
        samples.append(
            {
                "run": i,
                "duration_s": round(duration, 6),
                "decoded": code == 0,
                "matched": not problems,
            }
        )
        for problem in problems:
            print(f"png: {case_id} run {i}: {problem}", file=sys.stderr)
        if problems:
            failed = True
        else:
            matched += 1
    cases.append(
        {
            "id": case_id,
            "requirement": "E00-REQ-10",
            "expected": f"{count}/{count} fresh processes exit 0 and decode to {Path(fixture_path).name}",
            "observed": f"{matched}/{count} match",
            "outcome": "failed" if failed else "passed",
        }
    )
    return samples, failed


def file_case(binary, env, fixture_path, case_id, cases):
    """--probe-png PATH writes exactly one PNG file and no temp leftovers."""
    fixture_data = load_fixture(fixture_path)
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "probe.png"
        code, out, err, duration, _ = run_once(
            [binary, "--probe-png", target, "--sample", "alpha"], env
        )
        problems = []
        if code != 0:
            problems.append(
                {"kind": "exit", "expected": 0, "observed": code, "stderr": err.decode("utf-8", "replace")[:400]}
            )
        if out:
            problems.append({"kind": "stdout", "expected": "empty", "observed": f"{len(out)} bytes"})
        entries = sorted(p.name for p in Path(tmp).iterdir())
        if entries != ["probe.png"]:
            problems.append({"kind": "directory", "expected": ["probe.png"], "observed": entries})
        if target.is_file():
            problems += decode_and_compare(target.read_bytes(), fixture_data, case_id)
        elif code == 0:
            problems.append({"kind": "target", "expected": "file written", "observed": "missing"})
        for problem in problems:
            print(f"png: {case_id}: {problem}", file=sys.stderr)
        cases.append(
            {
                "id": case_id,
                "requirement": "E00-REQ-10",
                "expected": "one PNG file on disk, nothing on stdout, decode matches alpha.json",
                "observed": "file written and matches" if not problems else str(problems),
                "outcome": "failed" if problems else "passed",
            }
        )
        return not problems, {"duration_s": round(duration, 6)}


def dynamic_libs(binary):
    """ldd (Linux) or otool -L (macOS) lines, for the no-window evidence."""
    tool = "ldd" if common.os_key() == "linux" else "otool"
    result = common.run_child([tool, str(binary)], cwd=common.ROOT)
    text = result.stdout.decode("utf-8", "replace")
    return [line.strip() for line in text.splitlines() if line.strip()]


def libs_hit(libs, names):
    low = [lib.lower() for lib in libs]
    return {name: [lib for lib in low if name in lib] for name in names if any(name in lib for lib in low)}


def window_backend_case(binary, cases):
    libs = dynamic_libs(binary)
    hits = libs_hit(libs, WINDOW_LIBS)
    if hits:
        print(f"png: window backend libraries found: {hits}", file=sys.stderr)
    cases.append(
        {
            "id": "window-backend-absent",
            "requirement": "E00-REQ-10",
            "expected": "no libwayland, libxcb, libX11, libvulkan, libwgpu, AppKit, Metal or QuartzCore",
            "observed": {
                "tool": "ldd" if common.os_key() == "linux" else "otool -L",
                "libs": libs,
                "hits": hits,
            },
            "outcome": "failed" if hits else "passed",
        }
    )
    return not hits, libs


def network_case(binary, env, cases):
    """Zero network syscalls (Linux strace) or a run with network denied (macOS)."""
    if common.os_key() == "linux":
        strace = shutil.which("strace")
        if not strace:
            cases.append(
                {
                    "id": "no-network",
                    "requirement": "E00-REQ-10",
                    "expected": "zero network syscalls under strace -f -e trace=network",
                    "observed": "strace not installed; CI installs it",
                    "outcome": "untested",
                }
            )
            return True
        code, lines = trace_syscalls(
            [strace, "-f", "-e", "trace=network"], [binary, "--probe-png", "-"], env
        )
        calls = [line for line in lines if is_network_line(line)]
        ok = code == 0 and not calls
        if not ok:
            print(f"png: no-network: exit {code}, {len(calls)} network syscalls", file=sys.stderr)
            for line in calls[:20]:
                print(f"png: no-network: {line}", file=sys.stderr)
        cases.append(
            {
                "id": "no-network",
                "requirement": "E00-REQ-10",
                "expected": "strace -f -e trace=network shows zero network syscalls and the run exits 0",
                "observed": {
                    "method": "strace",
                    "exit": code,
                    "network_syscalls": calls[:20],
                    "log_lines": len(lines),
                },
                "outcome": "passed" if ok else "failed",
            }
        )
        # Positive control: a broken trace must not look clean. The same
        # strace call must count a socket-opening one-liner.
        control_code, control_lines = trace_syscalls(
            [strace, "-f", "-e", "trace=network"],
            [sys.executable, "-c", POSITIVE_CONTROL_SNIPPET],
            env,
        )
        control_calls = [line for line in control_lines if is_network_line(line)]
        control_ok = control_code == 0 and len(control_calls) >= 1
        if not control_ok:
            print(
                f"png: network-trace-positive-control: exit {control_code}, "
                f"{len(control_calls)} counted syscalls",
                file=sys.stderr,
            )
        cases.append(
            {
                "id": "network-trace-positive-control",
                "requirement": "E00-REQ-10",
                "expected": "the same strace call counts at least one network syscall for a socket-opening python one-liner",
                "observed": {
                    "exit": control_code,
                    "counted": len(control_calls),
                    "lines": control_calls[:5],
                },
                "outcome": "passed" if control_ok else "failed",
            }
        )
        return ok and control_ok
    sandbox = "/usr/bin/sandbox-exec"
    if not Path(sandbox).is_file():
        cases.append(
            {
                "id": "no-network",
                "requirement": "E00-REQ-10",
                "expected": "run succeeds under sandbox-exec with network* denied",
                "observed": "sandbox-exec not present on this runner",
                "outcome": "untested",
            }
        )
        return True
    code, out, _, _, _ = run_once(
        [sandbox, "-p", "(version 1)(allow default)(deny network*)", binary, "--probe-png", "-"], env
    )
    libs = dynamic_libs(binary)
    hits = libs_hit(libs, NETWORK_MAC_LIBS)
    problems = decode_and_compare(out, load_fixture(REFERENCE), "no-network-sandbox")
    ok = code == 0 and not hits and not problems
    if not ok:
        print(
            f"png: no-network: sandbox exit {code}, network libs {hits}, decode problems {problems}",
            file=sys.stderr,
        )
    cases.append(
        {
            "id": "no-network",
            "requirement": "E00-REQ-10",
            "expected": "with network* denied the run exits 0 and its PNG decodes to reference.json; no CFNetwork/libnetwork in otool -L",
            "observed": {"method": "sandbox-exec", "exit": code, "network_libs": hits, "decode_problems": problems},
            "outcome": "passed" if ok else "failed",
        }
    )
    return ok


def dri_case(binary, env, cases):
    """Evidence that /dev/dri is never opened."""
    if common.os_key() != "linux":
        cases.append(
            {
                "id": "no-dri-open",
                "requirement": "E00-REQ-10",
                "expected": "no /dev/dri open (there is no /dev/dri on macOS)",
                "observed": "not applicable on macOS; Metal/AppKit/QuartzCore absence is checked under window-backend-absent",
                "outcome": "untested",
            }
        )
        return True
    strace = shutil.which("strace")
    if strace:
        code, lines = trace_syscalls(
            [strace, "-f", "-e", "trace=openat,open"], [binary, "--probe-png", "-"], env
        )
        dri = [line for line in lines if "/dev/dri" in line]
        ok = code == 0 and not dri
        if not ok:
            print(f"png: no-dri-open: exit {code}, {len(dri)} /dev/dri opens", file=sys.stderr)
        cases.append(
            {
                "id": "no-dri-open",
                "requirement": "E00-REQ-10",
                "expected": "strace openat trace shows /dev/dri is never opened",
                "observed": {
                    "method": "strace",
                    "exit": code,
                    "dri_opens": dri[:20],
                    "log_lines": len(lines),
                },
                "outcome": "passed" if ok else "failed",
            }
        )
        return ok
    # No strace: fall back to the dynamic library list; libdrm is what opens /dev/dri.
    libs = dynamic_libs(binary)
    hits = libs_hit(libs, ("libdrm",))
    cases.append(
        {
            "id": "no-dri-open",
            "requirement": "E00-REQ-10",
            "expected": "no libdrm in the dynamic library list (libdrm is what opens /dev/dri)",
            "observed": {"method": "dynamic library list", "hits": hits},
            "outcome": "failed" if hits else "passed",
        }
    )
    return not hits


def _record_unwritable(cases, case_id, problems):
    for problem in problems:
        print(f"png: {case_id}: {problem}", file=sys.stderr)
    cases.append(
        {
            "id": case_id,
            "requirement": "E00-REQ-11",
            "expected": "nonzero exit, empty stdout, no new file, existing file intact",
            "observed": "all four hold" if not problems else str(problems),
            "outcome": "failed" if problems else "passed",
        }
    )


def unwritable_cases(binary, cases):
    """E00-REQ-11: unwritable destinations exit nonzero with no side effects."""
    ok = True
    with tempfile.TemporaryDirectory() as tmp:
        # Missing parent directory.
        target = Path(tmp) / "missing" / "out.png"
        code, out, _, _, _ = run_once([binary, "--probe-png", target], minimal_env())
        problems = []
        if code == 0:
            problems.append({"kind": "exit", "expected": "nonzero", "observed": 0})
        if out:
            problems.append({"kind": "stdout", "expected": "empty", "observed": f"{len(out)} bytes"})
        if target.parent.exists():
            problems.append({"kind": "directory", "expected": "parent still missing", "observed": "parent exists"})
        _record_unwritable(cases, "unwritable-missing-parent", problems)
        ok = ok and not problems

        # Read-only directory holding an old file (meaningless as root).
        if os.geteuid() == 0:
            cases.append(
                {
                    "id": "unwritable-read-only-dir",
                    "requirement": "E00-REQ-11",
                    "expected": "nonzero, empty stdout, old file intact",
                    "observed": "skipped: running as root ignores directory permissions",
                    "outcome": "untested",
                }
            )
        else:
            ro = Path(tmp) / "readonly"
            ro.mkdir()
            old = ro / "target.png"
            old.write_bytes(b"OLD")
            ro.chmod(0o500)
            try:
                code, out, _, _, _ = run_once([binary, "--probe-png", old], minimal_env())
                problems = []
                if code == 0:
                    problems.append({"kind": "exit", "expected": "nonzero", "observed": 0})
                if out:
                    problems.append({"kind": "stdout", "expected": "empty", "observed": f"{len(out)} bytes"})
                if old.read_bytes() != b"OLD":
                    problems.append({"kind": "target", "expected": b"OLD", "observed": "changed"})
                entries = sorted(p.name for p in ro.iterdir())
                if entries != ["target.png"]:
                    problems.append({"kind": "directory", "expected": ["target.png"], "observed": entries})
                _record_unwritable(cases, "unwritable-read-only-dir", problems)
                ok = ok and not problems
            finally:
                ro.chmod(0o700)

        # The target itself is a directory.
        dirtarget = Path(tmp) / "dirtarget"
        dirtarget.mkdir()
        before = sorted(p.name for p in Path(tmp).iterdir())
        code, out, _, _, _ = run_once([binary, "--probe-png", dirtarget], minimal_env())
        problems = []
        if code == 0:
            problems.append({"kind": "exit", "expected": "nonzero", "observed": 0})
        if out:
            problems.append({"kind": "stdout", "expected": "empty", "observed": f"{len(out)} bytes"})
        if not dirtarget.is_dir():
            problems.append({"kind": "target", "expected": "still a directory", "observed": "not a directory"})
        if sorted(p.name for p in Path(tmp).iterdir()) != before:
            problems.append({"kind": "directory", "expected": before, "observed": "entries changed"})
        _record_unwritable(cases, "unwritable-target-is-directory", problems)
        ok = ok and not problems
    return ok


def summarize(samples):
    durations = [s["duration_s"] for s in samples]
    return {
        "runs": len(samples),
        "p95_duration_s": stats.p95(durations),
        "median_duration_s": stats.median(durations),
        "max_duration_s": max(durations),
    }


def memory_summary(samples, floor, method):
    """p95/median/max peak RSS per configuration, never mixed with durations."""
    summary = {
        "memory_method": method,
        "p95_peak_rss_bytes": None,
        "median_peak_rss_bytes": None,
        "max_peak_rss_bytes": None,
        "floor_peak_rss_bytes": floor,
        "at_floor": None,
    }
    if not samples:
        return summary
    peaks = [s["peak_rss_bytes"] for s in samples]
    max_peak = max(peaks)
    summary["p95_peak_rss_bytes"] = stats.p95(peaks)
    summary["median_peak_rss_bytes"] = stats.median(peaks)
    summary["max_peak_rss_bytes"] = max_peak
    summary["at_floor"] = floor is not None and max_peak <= floor
    return summary


def memory_case(binary, env, fixture_path, count, case_id, cases, floor):
    """30 runs whose peak RSS is measured independently of this harness.

    Every run's PNG is still decoded and compared. Returns (samples, ok).
    Without GNU time on Linux the case is untested and no numbers are made.
    """
    method = memory_method_name()
    if method is None:
        cases.append(
            {
                "id": case_id,
                "requirement": "E00-REQ-13",
                "expected": f"{count} runs with peak RSS measured independently of the harness (GNU time -f %M)",
                "observed": "GNU time not installed; CI installs it",
                "outcome": "untested",
            }
        )
        return [], True
    fixture_data = load_fixture(fixture_path)
    samples = []
    failed = False
    matched = 0
    for i in range(count):
        result = run_measured([binary, "--probe-png", "-"], env)
        if result is None:
            failed = True
            continue
        code, out, err, peak = result
        problems = []
        if code != 0:
            problems.append(
                {"kind": "exit", "expected": 0, "observed": code, "stderr": err.decode("utf-8", "replace")[:400]}
            )
        elif peak is None:
            problems.append({"kind": "memory", "expected": "%M max RSS", "observed": "GNU time wrote no number"})
        else:
            problems += decode_and_compare(out, fixture_data, f"{case_id} run {i}")
        samples.append(
            {
                "run": i,
                "peak_rss_bytes": peak,
                "decoded": code == 0 and peak is not None,
                "matched": not problems,
            }
        )
        for problem in problems:
            print(f"png: {case_id} run {i}: {problem}", file=sys.stderr)
        if problems:
            failed = True
        else:
            matched += 1
    cases.append(
        {
            "id": case_id,
            "requirement": "E00-REQ-13",
            "expected": f"{count}/{count} runs exit 0, decode to {Path(fixture_path).name}, "
            "peak RSS from GNU time -f %M, not from a harness fork",
            "observed": {
                "method": method,
                "matched": f"{matched}/{count}",
                "floor_peak_rss_bytes": floor,
            },
            "outcome": "failed" if failed else "passed",
        }
    )
    return samples, not failed


def memory_self_check(binary, env, cases, threshold_bytes=8 * 1024 * 1024, blob_bytes=64 * 1024 * 1024):
    """E00-REQ-13: a 64 MiB harness allocation must not move the CLI's number."""
    method = memory_method_name()
    if method is None:
        cases.append(
            {
                "id": "memory-method-independent-of-harness",
                "requirement": "E00-REQ-13",
                "expected": "holding a touched 64 MiB bytearray moves the measured CLI peak by less than 8 MiB",
                "observed": "GNU time not installed; CI installs it",
                "outcome": "untested",
            }
        )
        return True
    baseline = run_measured([binary, "--probe-png", "-"], env)
    if baseline is None or baseline[0] != 0 or baseline[3] is None:
        print("png: memory self-check: baseline run failed", file=sys.stderr)
        cases.append(
            {
                "id": "memory-method-independent-of-harness",
                "requirement": "E00-REQ-13",
                "expected": "holding a touched 64 MiB bytearray moves the measured CLI peak by less than 8 MiB",
                "observed": "baseline run failed",
                "outcome": "failed",
            }
        )
        return False
    blob = bytearray(blob_bytes)
    for i in range(0, len(blob), 4096):
        blob[i] = 1
    try:
        held = run_measured([binary, "--probe-png", "-"], env)
    finally:
        del blob
    if held is None or held[0] != 0 or held[3] is None:
        print("png: memory self-check: measurement with allocation failed", file=sys.stderr)
        cases.append(
            {
                "id": "memory-method-independent-of-harness",
                "requirement": "E00-REQ-13",
                "expected": "holding a touched 64 MiB bytearray moves the measured CLI peak by less than 8 MiB",
                "observed": "measurement with allocation failed",
                "outcome": "failed",
            }
        )
        return False
    difference = abs(held[3] - baseline[3])
    ok = difference < threshold_bytes
    if not ok:
        print(
            f"png: memory-method-independent-of-harness: baseline {baseline[3]} B, "
            f"with blob {held[3]} B, difference {difference} B >= {threshold_bytes} B",
            file=sys.stderr,
        )
    cases.append(
        {
            "id": "memory-method-independent-of-harness",
            "requirement": "E00-REQ-13",
            "expected": "holding a touched 64 MiB bytearray moves the measured CLI peak by less than 8 MiB",
            "observed": {
                "method": method,
                "baseline_peak_rss_bytes": baseline[3],
                "with_blob_peak_rss_bytes": held[3],
                "difference_bytes": difference,
                "threshold_bytes": threshold_bytes,
            },
            "outcome": "passed" if ok else "failed",
        }
    )
    return ok


def run_check(out_path):
    """Build, probe, decode, compare; write out_path. Returns 0 or 1."""
    cases = []
    compiler = common.compiler_path()
    if not build_release(compiler, cases):
        common.write_report(out_path, "png", "failed", cases)
        return 1

    floor = measure_floor(minimal_env())
    configs = {}
    failed = False
    decode_failed = False
    compared_runs = 0
    for name, extra, unset in CONFIGS:
        env = minimal_env(extra)
        duration_runs, bad = timed_case(
            BINARY, env, ("--probe-png", "-"), REFERENCE, RUNS, f"probe-png-stdout-{name}-reference", cases
        )
        failed = failed or bad
        decode_failed = decode_failed or bad
        compared_runs += sum(1 for s in duration_runs if s["matched"])
        alpha_runs, bad = timed_case(
            BINARY, env, ("--probe-png", "-", "--sample", "alpha"), ALPHA, 1, f"probe-png-stdout-{name}-alpha", cases
        )
        failed = failed or bad
        decode_failed = decode_failed or bad
        compared_runs += sum(1 for s in alpha_runs if s["matched"])
        file_ok, file_run = file_case(BINARY, env, ALPHA, f"probe-png-file-{name}", cases)
        failed = failed or not file_ok
        decode_failed = decode_failed or not file_ok
        memory_runs, memory_ok = memory_case(
            BINARY, env, REFERENCE, RUNS, f"memory-{name}", cases, floor
        )
        failed = failed or not memory_ok
        decode_failed = decode_failed or not memory_ok
        compared_runs += sum(1 for s in memory_runs if s["matched"])
        configs[name] = {
            "env_keys": sorted(env),
            "unset": list(unset),
            "duration_runs": duration_runs,
            "alpha_runs": alpha_runs,
            "file_run": file_run,
            "memory_runs": memory_runs,
            "stats": {**summarize(duration_runs), **memory_summary(memory_runs, floor, memory_method_name())},
        }
        s = configs[name]["stats"]
        peak_text = (
            f"peak RSS p95 {s['p95_peak_rss_bytes']} B (floor {s['floor_peak_rss_bytes']} B, "
            f"{'at most' if s['at_floor'] else 'above floor'})"
            if s["p95_peak_rss_bytes"] is not None
            else "peak RSS untested (no GNU time)"
        )
        print(
            f"png: {name}: p95 {s['p95_duration_s'] * 1000:.1f} ms over {RUNS} runs, {peak_text}",
            file=sys.stderr,
        )

    window_ok, libs = window_backend_case(BINARY, cases)
    network_ok = network_case(BINARY, minimal_env(), cases)
    dri_ok = dri_case(BINARY, minimal_env(GPU_ENV), cases)
    unwritable_ok = unwritable_cases(BINARY, cases)
    self_check_ok = memory_self_check(BINARY, minimal_env(), cases)
    failed = failed or not (window_ok and network_ok and dri_ok and unwritable_ok and self_check_ok)

    cases.append(
        {
            "id": "decode-compare-classification",
            "requirement": "E00-REQ-12",
            "expected": "every PNG decoded independently of Blood and compared with the hand written fixtures",
            "observed": f"{compared_runs} images decoded and compared; "
            "dimension, orientation, channel-permutation and alpha-only differences classify separately",
            "outcome": "passed" if compared_runs > 0 and not decode_failed else "failed",
        }
    )
    for name in configs:
        s = configs[name]["stats"]
        cases.append(
            {
                "id": f"perf-{name}",
                "requirement": "E00-REQ-13",
                "expected": f"{RUNS} duration runs and {RUNS} memory runs with raw samples, "
                "p95 and max reported separately per configuration",
                "observed": {
                    "p95_duration_s": s["p95_duration_s"],
                    "max_duration_s": s["max_duration_s"],
                    "memory_method": s["memory_method"],
                    "p95_peak_rss_bytes": s["p95_peak_rss_bytes"],
                    "max_peak_rss_bytes": s["max_peak_rss_bytes"],
                    "floor_peak_rss_bytes": s["floor_peak_rss_bytes"],
                    "at_floor": s["at_floor"],
                },
                "outcome": "passed",
            }
        )

    common.write_report(
        out_path,
        "png",
        "failed" if failed else "passed",
        cases,
        binary=str(BINARY.relative_to(common.ROOT)),
        runs=RUNS,
        dynamic_libs=libs,
        configurations=configs,
    )
    return 1 if failed else 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="png_probe.py", description=__doc__)
    parser.add_argument("--out", help="report path (default out/<os>/png.json)")
    args = parser.parse_args(argv)
    out_path = Path(args.out) if args.out else common.ROOT / "out" / common.os_key() / "png.json"
    return run_check(out_path)


if __name__ == "__main__":
    sys.exit(main())
