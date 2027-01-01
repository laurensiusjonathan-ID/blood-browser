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

Further evidence: library allowlists, no network syscalls on Linux, a
successful run with the network denied on macOS, and exact write failure
diagnostics without filesystem side effects.

Exit codes: 0 passed, 1 failed, 3 untested.
"""

import argparse
import itertools
import json
import math
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import common
import pngread
import stats
from png_system import (
    dri_case,
    is_network_line as is_network_line,  # Re-export for callers of png_probe.
    minimal_env,
    network_case,
    record,
    run_once,
    timeout_problem,
    unwritable_cases,
    window_backend_case,
)

ENTRY = "browser.headless.main"
BINARY = common.ROOT / "out" / "bin" / "headless-release"
RUNS = 30
REFERENCE = common.ROOT / "tests" / "fixtures" / "pattern" / "reference.json"
ALPHA = common.ROOT / "tests" / "fixtures" / "pattern" / "alpha.json"
GPU_ENV = {
    "VK_ICD_FILENAMES": "/nonexistent",
    "VK_DRIVER_FILES": "/nonexistent",
    "LIBGL_DRIVERS_PATH": "/nonexistent",
}
CONFIGS = (
    ("no_display", (), ("DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR")),
    ("no_gpu_driver", tuple(GPU_ENV.items()), ("DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR")),
)


def load_fixture(path):
    with open(path, "rb") as f:
        return json.load(f)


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


def orientation(want, got, same_size, swapped_size):
    if same_size:
        if got == want[::-1]:
            return "flip vertical"
        mirrored = [row[::-1] for row in want]
        if got == mirrored:
            return "flip horizontal"
        if got == mirrored[::-1]:
            return "rotate 180"
    if swapped_size:
        transposed = [list(row) for row in zip(*want)]
        if got == transposed:
            return "transpose"
        if got == [row[::-1] for row in transposed]:
            return "rotate 90"
        if got == transposed[::-1]:
            return "rotate 270"
        if got == [row[::-1] for row in transposed[::-1]]:
            return "transpose along the other diagonal"
    return None


def channel_permutation(want, got):
    for perm in itertools.permutations(range(4)):
        if all(
            tuple(px[i] for i in perm) == w
            for wrow, grow in zip(want, got)
            for w, px in zip(wrow, grow)
        ):
            return list(perm)
    return None


def compare_pixels(rows, width, height, reference):
    """Classify orientation first, retaining ambiguous channel matches."""
    want = [[_hex_to_rgba(c) for c in row] for row in reference["rows"]]
    want_w, want_h = reference["width"], reference["height"]
    same_size = (width, height) == (want_w, want_h)
    swapped_size = (width, height) == (want_h, want_w)
    got = [list(row) for row in rows]
    if same_size and got == want:
        return []
    transform = orientation(want, got, same_size, swapped_size)
    perm = channel_permutation(want, got) if same_size else None
    if transform:
        problem = {"kind": "orientation", "observed": transform}
        if perm:
            problem["also_matches"] = f"channels {perm}"
        return [problem]
    if not same_size:
        return [{"kind": "dimensions", "expected": f"{want_w}x{want_h}", "observed": f"{width}x{height}"}]
    if perm:
        return [{"kind": "channels", "permutation": perm}]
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
    try:
        result = common.run_child([compiler, "build", "--release", ENTRY, "-o", BINARY], cwd=common.ROOT)
    except subprocess.TimeoutExpired as exc:
        record(cases, "build-release", "release build completes", timeout_problem(exc), "failed")
        return False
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


def exit_problem(code, err):
    text = err.decode("utf-8", "replace").replace(str(common.ROOT), ".").strip()
    return {"kind": "exit", "expected": 0, "observed": code, "stderr": text[:400]}


def timed_case(binary, env, args, fixture_path, count, case_id, cases, *, memory=False, floor=None):
    """Check every PNG, retaining separate duration and peak memory samples."""
    requirement = "E00-REQ-13" if memory else "E00-REQ-10"
    expected = f"{count}/{count} fresh processes exit 0 and decode to {fixture_path.name}"
    metric = "peak_rss_bytes" if memory else "duration_s"
    if memory:
        expected += " with independent peak RSS"
        if memory_method_name() is None:
            record(cases, case_id, expected, "GNU time not installed", "untested", requirement)
            return [], False
    fixture_data = load_fixture(fixture_path)
    samples = []
    for i in range(count):
        argv = [binary, *args]
        try:
            if memory:
                result = run_measured(argv, env)
                if result is None:
                    break
                code, out, err, value = result
            else:
                code, out, err, duration, _ = run_once(argv, env)
                value = round(duration, 6)
        except subprocess.TimeoutExpired as exc:
            # Stop this series after a hang, but still exercise other cases.
            samples.append({"run": i, metric: None, "decoded": False, "matched": False,
                            "problems": [timeout_problem(exc)]})
            break
        if code:
            problems = [exit_problem(code, err)]
        else:
            problems = decode_and_compare(out, fixture_data, f"{case_id} run {i}")
        decoded = code == 0 and not any(p["kind"] == "decode" for p in problems)
        if value is None:
            problems.append({"kind": "memory", "observed": "GNU time wrote no number"})
        sample = {"run": i, metric: value, "decoded": decoded, "matched": not problems}
        if problems:
            sample["problems"] = problems
        samples.append(sample)
    matched = sum(s["matched"] for s in samples)
    observed = {"matched": f"{matched}/{count}"}
    if memory:
        observed.update(method=memory_method_name(), floor_peak_rss_bytes=floor)
    if matched != count:
        observed["problems"] = [p for s in samples for p in s.get("problems", [])]
    record(cases, case_id, expected, observed, "passed" if matched == count else "failed", requirement)
    return samples, matched != count


def file_case(binary, env, fixture_path, case_id, cases):
    """--probe-png PATH writes exactly one PNG file and no temp leftovers."""
    fixture_data = load_fixture(fixture_path)
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "probe.png"
        try:
            code, out, err, duration, _ = run_once(
                [binary, "--probe-png", target, "--sample", "alpha"], env
            )
        except subprocess.TimeoutExpired as exc:
            record(cases, case_id, "one PNG file", timeout_problem(exc), "failed")
            return False, {"duration_s": None}
        problems = []
        if code != 0:
            problems.append(exit_problem(code, err))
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


def summarize(samples):
    durations = [s["duration_s"] for s in samples]
    if not durations or None in durations:
        return {"runs": len(samples), "p95_duration_s": None, "median_duration_s": None, "max_duration_s": None}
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
    if not samples or any(s["peak_rss_bytes"] is None for s in samples):
        return summary
    peaks = [s["peak_rss_bytes"] for s in samples]
    max_peak = max(peaks)
    summary["p95_peak_rss_bytes"] = stats.p95(peaks)
    summary["median_peak_rss_bytes"] = stats.median(peaks)
    summary["max_peak_rss_bytes"] = max_peak
    summary["at_floor"] = floor is not None and max_peak <= floor
    return summary


def perf_outcome(durations, memory, method):
    def complete(samples, metric):
        return len(samples) == RUNS and all(
            s["matched"] and type(s.get(metric)) in (int, float) and math.isfinite(s[metric])
            for s in samples
        )

    if not complete(durations, "duration_s"):
        return "failed"
    if method is None and not memory:
        return "untested"
    return "passed" if complete(memory, "peak_rss_bytes") else "failed"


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
    """Build and probe a fresh binary. Return 0 passed, 1 failed, 3 untested."""
    Path(out_path).unlink(missing_ok=True)
    cases = []
    compiler = common.compiler_path()
    if not build_release(compiler, cases):
        common.write_report(out_path, "png", "failed", cases)
        return 1

    try:
        floor = measure_floor(minimal_env())
    except subprocess.TimeoutExpired as exc:
        record(cases, "memory-floor", "measure true RSS", timeout_problem(exc), "failed", "E00-REQ-13")
        floor = None
    configs = {}
    decode_failed = False
    compared_runs = 0
    for name, extra, unset in CONFIGS:
        env = minimal_env(extra)
        duration_runs, bad = timed_case(
            BINARY, env, ("--probe-png", "-"), REFERENCE, RUNS, f"probe-png-stdout-{name}-reference", cases
        )
        decode_failed = decode_failed or bad
        compared_runs += sum(1 for s in duration_runs if s["matched"])
        alpha_runs, bad = timed_case(
            BINARY, env, ("--probe-png", "-", "--sample", "alpha"), ALPHA, 1, f"probe-png-stdout-{name}-alpha", cases
        )
        decode_failed = decode_failed or bad
        compared_runs += sum(1 for s in alpha_runs if s["matched"])
        file_ok, file_run = file_case(BINARY, env, ALPHA, f"probe-png-file-{name}", cases)
        decode_failed = decode_failed or not file_ok
        memory_runs, bad = timed_case(
            BINARY, env, ("--probe-png", "-"), REFERENCE, RUNS, f"memory-{name}", cases,
            memory=True, floor=floor,
        )
        decode_failed = decode_failed or bad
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
        if s["p95_duration_s"] is not None:
            peak_text = "peak RSS unavailable"
            if s["p95_peak_rss_bytes"] is not None:
                relation = "at most" if s["at_floor"] else "above floor"
                peak_text = f"peak RSS p95 {s['p95_peak_rss_bytes']} B (floor {floor} B, {relation})"
            print(
                f"png: {name}: p95 {s['p95_duration_s'] * 1000:.1f} ms over {RUNS} runs, {peak_text}",
                file=sys.stderr,
            )

    def check_network_png(data):
        return decode_and_compare(data, load_fixture(REFERENCE), "no-network-sandbox")

    libs = window_backend_case(BINARY, cases)
    network_case(BINARY, minimal_env(), cases, check_network_png, libs)
    dri_case(BINARY, minimal_env(GPU_ENV), cases)
    unwritable_cases(BINARY, cases)
    try:
        memory_self_check(BINARY, minimal_env(), cases)
    except subprocess.TimeoutExpired as exc:
        record(cases, "memory-method-independent-of-harness", "measure CLI with and without allocation",
               timeout_problem(exc), "failed", "E00-REQ-13")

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
    for name, config in configs.items():
        s = config["stats"]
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
                "outcome": perf_outcome(config["duration_runs"], config["memory_runs"], s["memory_method"]),
            }
        )

    outcome = common.overall(cases)
    common.write_report(
        out_path,
        "png",
        outcome,
        cases,
        binary=str(BINARY.relative_to(common.ROOT)),
        runs=RUNS,
        dynamic_libs=libs,
        configurations=configs,
    )
    return {"passed": 0, "failed": 1, "untested": 3}[outcome]


def main(argv=None):
    parser = argparse.ArgumentParser(prog="png_probe.py", description=__doc__)
    parser.add_argument("--out", help="report path (default out/<os>/png.json)")
    args = parser.parse_args(argv)
    common.exit_on_signals()
    out_path = Path(args.out) if args.out else common.ROOT / "out" / common.os_key() / "png.json"
    try:
        return run_check(out_path)
    except Exception as exc:
        print(f"png: unexpected {type(exc).__name__}", file=sys.stderr)
        try:
            out_path.unlink(missing_ok=True)
        except OSError:
            print("png: could not remove report", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
