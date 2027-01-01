"""Foundation verify driver (E00-S2).

`verify.py [--out DIR]` runs, in order: blood check, blood lint, blood test,
depgraph, pattern and PNG checks. It prints `ok|FAIL|UNTESTED name (ms)` per
step, runs every step even after a failure, prints the compiler's own
diagnostics for check/lint/test failures, and exits 1 for failures or untested steps.

This is the shared command for S3, S5 and S6; add steps to the list below.
"""

import argparse
import sys
import time
import traceback
from pathlib import Path

import common
import depgraph
import pattern
import png_probe


def blood_step(subcommand):
    def step():
        compiler = common.compiler_path()
        result = common.run_child([compiler, subcommand], cwd=common.ROOT)
        if result.returncode != 0:
            # Compiler diagnostics name source lines; they contain no secrets.
            sys.stderr.write(result.stdout.decode("utf-8", "replace"))
            sys.stderr.write(result.stderr.decode("utf-8", "replace"))
        return result.returncode == 0

    return step


def tool_step(run_check, report_name):
    def step(out_dir):
        # An old report must not outlive a check that fails or crashes.
        (out_dir / report_name).unlink(missing_ok=True)
        try:
            code = run_check(out_dir / report_name)
            return None if code == 3 else code == 0
        except Exception:
            traceback.print_exc()
            return False

    return step


STEPS = (
    ("check", lambda out_dir: blood_step("check")()),
    ("lint", lambda out_dir: blood_step("lint")()),
    ("test", lambda out_dir: blood_step("test")()),
    ("depgraph", tool_step(depgraph.run_check, "depgraph.json")),
    ("pattern", tool_step(pattern.run_check, "pattern.json")),
    ("png", tool_step(png_probe.run_check, "png.json")),
)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="verify.py", description=__doc__)
    parser.add_argument("--out", help="report directory (default out/<os>)")
    args = parser.parse_args(argv)
    out_dir = Path(args.out) if args.out else common.ROOT / "out" / common.os_key()

    failed = False
    for name, step in STEPS:
        start = time.monotonic()
        ok = step(out_dir)
        elapsed_ms = int((time.monotonic() - start) * 1000)
        label = "UNTESTED" if ok is None else "ok" if ok else "FAIL"
        print(f"{label} {name} ({elapsed_ms})")
        failed = failed or not ok
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
