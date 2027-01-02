#!/usr/bin/env python3
"""Record GitHub Actions matrix step outcomes as a check report (E00-S9).

Reads `toJSON(steps)` from the `STEPS_JSON` environment variable and writes
`ci_steps.json` with one case per required step ID for the target OS.
Uses `outcome` (never `conclusion`) and never prints or stores step `outputs`
or any other step metadata. Exits 0 when the report was written, nonzero if
`STEPS_JSON` is missing or unreadable.
"""

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import common  # noqa: E402

COMMON_STEP_IDS = (
    "install_toolchain",
    "probe_toolchain",
    "probe_tests",
    "verify",
    "unit_tests",
    "window_probe",
    "frame_probe",
    "shell_probe",
    "baseline",
)
LINUX_EXTRA_STEP_IDS = (
    "install_linux_deps",
    "install_wgpu",
)
REQUIRED_STEP_IDS = {
    "linux": COMMON_STEP_IDS + LINUX_EXTRA_STEP_IDS,
    "macos": COMMON_STEP_IDS,
}


def map_step_outcome(step_obj):
    """Map one GitHub step dict's `outcome` (never `conclusion`) to (case_outcome, observed)."""
    if not isinstance(step_obj, dict):
        return "untested", "missing"
    raw = step_obj.get("outcome")
    if raw is None:
        return "untested", "missing"
    if raw == "success":
        return "passed", "success"
    if raw == "failure":
        return "failed", "failure"
    if raw in ("skipped", "cancelled"):
        return "untested", raw
    return "failed", "unexpected_outcome"


def build_cases(steps_map, os_name):
    if os_name not in REQUIRED_STEP_IDS:
        raise ValueError(f"unsupported os: {os_name!r}")
    if not isinstance(steps_map, dict):
        raise ValueError("STEPS_JSON must decode to a JSON object")
    cases = []
    for step_id in REQUIRED_STEP_IDS[os_name]:
        outcome, observed = map_step_outcome(steps_map.get(step_id))
        cases.append({
            "id": step_id,
            "requirement": "E00-REQ-27, E00-REQ-28",
            "expected": "success",
            "observed": observed,
            "outcome": outcome,
        })
    return cases


def write_ci_steps_report(out_path, os_name, steps_json_text):
    out_path = Path(out_path)
    out_path.unlink(missing_ok=True)
    if not steps_json_text or not steps_json_text.strip():
        raise ValueError("STEPS_JSON is missing or empty")
    try:
        steps_map = json.loads(steps_json_text)
    except ValueError:
        raise ValueError("STEPS_JSON is not valid JSON") from None
    cases = build_cases(steps_map, os_name)
    outcome = common.overall(cases)
    common.write_report(out_path, "ci_steps", outcome, cases)
    return outcome, cases


def main(argv=None):
    common.exit_on_signals()
    parser = argparse.ArgumentParser(prog="ci_steps.py", description=__doc__)
    parser.add_argument("--out", required=True, help="output ci_steps.json report path")
    parser.add_argument("--os", choices=("linux", "macos"), help="target OS (default common.os_key())")
    args = parser.parse_args(argv)
    os_name = args.os or common.os_key()

    try:
        outcome, cases = write_ci_steps_report(args.out, os_name, os.environ.get("STEPS_JSON", ""))
    except ValueError as exc:
        print(f"ci_steps: {exc}", file=sys.stderr)
        return 1
    passed = sum(c["outcome"] == "passed" for c in cases)
    failed = sum(c["outcome"] == "failed" for c in cases)
    untested = sum(c["outcome"] == "untested" for c in cases)
    print(f"ci_steps: {outcome} ({passed} passed, {failed} failed, {untested} untested) -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
