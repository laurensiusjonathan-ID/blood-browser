"""Foundation verify driver (E00-S2).

`verify.py [--out DIR]` runs, in order: blood check, blood lint, blood test,
depgraph, pattern, PNG, IPC, sandbox and document checks. It prints `ok|FAIL|UNTESTED name (ms)` per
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
import document_probe
import ipc_probe
import pattern
import png_probe
import sandbox_probe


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
        code = run_check(out_dir / report_name)
        return None if code == 3 else code == 0

    return step


STEPS = (
    ("check", lambda out_dir: blood_step("check")()),
    ("lint", lambda out_dir: blood_step("lint")()),
    ("test", lambda out_dir: blood_step("test")()),
    ("depgraph", tool_step(depgraph.run_check, "depgraph.json")),
    ("pattern", tool_step(pattern.run_check, "pattern.json")),
    ("png", tool_step(png_probe.run_check, "png.json")),
    ("ipc", tool_step(ipc_probe.run_check, "ipc.json")),
    ("sandbox", tool_step(sandbox_probe.run_check, "sandbox.json")),
    ("document", tool_step(document_probe.run_check, "document.json")),
)


def run_step(step, out_dir):
    """True if the step passed, None if it is untested. A step that stops early fails; later steps still run."""
    try:
        return step(out_dir)
    except SystemExit as e:
        # die() has already said why. A signal (128 + n) ends the whole run.
        if isinstance(e.code, int) and e.code > 128:
            raise
        return False
    except Exception:
        traceback.print_exc()
        return False


def main(argv=None):
    parser = argparse.ArgumentParser(prog="verify.py", description=__doc__)
    parser.add_argument("--out", help="report directory (default out/<os>)")
    args = parser.parse_args(argv)
    common.exit_on_signals()
    out_dir = Path(args.out) if args.out else common.ROOT / "out" / common.os_key()

    # First, so that no step below can leave an old passing report behind.
    (out_dir / "verify.json").unlink(missing_ok=True)
    for name, _ in STEPS:
        (out_dir / f"{name}.json").unlink(missing_ok=True)

    failed = False
    cases = []
    ran = set()
    try:
        for name, step in STEPS:
            start = time.monotonic()
            ok = run_step(step, out_dir)
            elapsed_ms = int((time.monotonic() - start) * 1000)
            label = "UNTESTED" if ok is None else "ok" if ok else "FAIL"
            outcome = "untested" if ok is None else ("passed" if ok else "failed")
            cases.append({
                "id": name,
                "requirement": "E00-REQ-27",
                "expected": "passed",
                "observed": f"{label} ({elapsed_ms} ms)",
                "outcome": outcome,
            })
            ran.add(name)
            print(f"{label} {name} ({elapsed_ms})")
            failed = failed or not ok
    finally:
        for name, _ in STEPS:
            if name not in ran:
                cases.append({
                    "id": name,
                    "requirement": "E00-REQ-27",
                    "expected": "passed",
                    "observed": "not run",
                    "outcome": "untested",
                })
        common.write_report(out_dir / "verify.json", "verify", common.overall(cases), cases)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
