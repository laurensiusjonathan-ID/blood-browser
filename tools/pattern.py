"""Pattern reproduction check (E00-S2, E00-REQ-03).

`pattern.py check [--out FILE]` builds both clients, runs each with
--dump-pattern under an environment with no DISPLAY or WAYLAND_DISPLAY, and
compares the output with tests/fixtures/pattern/reference.json.

Exit codes: 0 both clients reproduce the reference, 1 any mismatch (one
stderr line per problem, naming the client, row and column where they apply).
"""

import argparse
import json
import re
import sys
from pathlib import Path

import common

REFERENCE = common.ROOT / "tests" / "fixtures" / "pattern" / "reference.json"
CLIENTS = (
    ("headless", "browser.headless.main"),
    ("desktop", "browser.desktop.main"),
)
BIN_DIR = common.ROOT / "out" / "bin"
REQUIREMENT = "E00-REQ-03"


def load_reference(path=REFERENCE):
    with open(path, "rb") as f:
        return json.load(f)


def reference_text(reference):
    """The exact stdout a correct client must print."""
    lines = [f"{reference['width']}x{reference['height']}"]
    for row in reference["rows"]:
        lines.append(" ".join(row))
    return "\n".join(lines) + "\n"


def compare(observed_text, reference):
    """Compare client output with the reference; return a list of problems.

    Each problem is a dict: size/rows/columns mismatches carry what differs,
    color problems carry row, column, expected and observed.
    """
    want_w = reference["width"]
    want_h = reference["height"]
    lines = observed_text.splitlines()
    if not lines:
        return [{"kind": "size", "expected": f"{want_w}x{want_h}", "observed": "<empty>"}]
    header = lines[0]
    match = re.fullmatch(r"(\d+)x(\d+)", header)
    if not match or int(match.group(1)) != want_w or int(match.group(2)) != want_h:
        return [{"kind": "size", "expected": f"{want_w}x{want_h}", "observed": header}]

    problems = []
    rows = lines[1:]
    if len(rows) != want_h:
        problems.append({"kind": "rows", "expected": want_h, "observed": len(rows)})
        return problems
    for y, row in enumerate(rows):
        cells = row.split(" ")
        if len(cells) != want_w:
            problems.append({"kind": "columns", "row": y, "expected": want_w, "observed": len(cells)})
            continue
        for x, cell in enumerate(cells):
            want = reference["rows"][y][x]
            if cell != want:
                problems.append(
                    {
                        "kind": "color",
                        "row": y,
                        "column": x,
                        "expected": want,
                        "observed": cell,
                    }
                )
    return problems


def problem_message(client, problem):
    kind = problem["kind"]
    if kind == "exit":
        return f"{client}: exit status: expected {problem['expected']}, observed {problem['observed']}"
    if kind == "size":
        return f"{client}: size mismatch: expected {problem['expected']}, observed {problem['observed']}"
    if kind == "rows":
        return f"{client}: row count mismatch: expected {problem['expected']}, observed {problem['observed']}"
    if kind == "columns":
        return f"{client}: row {problem['row']}: expected {problem['expected']} columns, observed {problem['observed']}"
    return (
        f"{client}: row {problem['row']} column {problem['column']}: "
        f"expected {problem['expected']}, observed {problem['observed']}"
    )


def build_client(compiler, client, entry):
    binary = BIN_DIR / client
    result = common.run_child([compiler, "build", entry, "-o", binary], cwd=common.ROOT)
    return binary, result


def run_check(out_path):
    Path(out_path).unlink(missing_ok=True)
    compiler = common.compiler_path()
    reference = load_reference()
    cases = []
    failed = False

    for client, entry in CLIENTS:
        binary, build = build_client(compiler, client, entry)
        if build.returncode != 0:
            print(f"pattern: build failed for {client} (status {build.returncode})", file=sys.stderr)
            _print_diagnostics(build)
            cases.append(
                {
                    "id": f"dump-pattern-{client}",
                    "requirement": REQUIREMENT,
                    "expected": reference_text(reference),
                    "observed": f"build failed with status {build.returncode}",
                    "outcome": "failed",
                }
            )
            failed = True
            continue

        # child_env() never forwards DISPLAY or WAYLAND_DISPLAY, so the client
        # cannot open a window even if it tried.
        run = common.run_child([binary, "--dump-pattern"], cwd=common.ROOT)
        observed = run.stdout.decode("utf-8", "replace")
        problems = compare(observed, reference)
        if run.returncode != 0:
            problems.insert(0, {"kind": "exit", "expected": 0, "observed": run.returncode})
        for problem in problems:
            print(f"pattern: {problem_message(client, problem)}", file=sys.stderr)
        if problems and run.returncode != 0:
            _print_diagnostics(run)
        cases.append(
            {
                "id": f"dump-pattern-{client}",
                "requirement": REQUIREMENT,
                "expected": reference_text(reference),
                "observed": observed,
                "exit_status": run.returncode,
                "outcome": "failed" if problems else "passed",
            }
        )
        failed = failed or bool(problems)

    common.write_report(out_path, "pattern", "failed" if failed else "passed", cases)
    return 1 if failed else 0


def _print_diagnostics(result):
    sys.stderr.write(result.stdout.decode("utf-8", "replace"))
    sys.stderr.write(result.stderr.decode("utf-8", "replace"))


def main(argv=None):
    parser = argparse.ArgumentParser(prog="pattern.py", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check", help="build both clients and compare their dumps with the reference")
    check.add_argument("--out", help="report path (default out/pattern.json)")
    args = parser.parse_args(argv)
    common.exit_on_signals()
    out_path = Path(args.out) if args.out else common.ROOT / "out" / "pattern.json"
    return run_check(out_path)


if __name__ == "__main__":
    sys.exit(main())
