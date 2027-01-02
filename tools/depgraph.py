"""Dependency graph checker (E00-S2, E00-REQ-04).

`depgraph.py check [--root DIR] [--out FILE]` runs `blood pkg graph --json`
in DIR and rejects any UI or presentation package reachable from the headless
path: every workspace member except browser.desktop and probe.

Exit codes: 0 clean (report written), 1 forbidden dependency (one stderr line
per violation), 2 the graph is unknown: the compiler failed, or a fetched
dependency is missing from package.lock, so what it brings in cannot be seen.
"""

import argparse
import json
import re
import sys
from pathlib import Path

import common

# Members that may sit outside the headless rule.
NON_HEADLESS = {"browser.desktop", "probe"}
# Packages no headless member may reach, directly or transitively.
FORBIDDEN_EXACT = {"gpu", "shader", "motion", "objc", "browser.desktop"}
# Fetched dependency names appear as `name: "..."` in package.lock.
LOCK_NAME_RE = re.compile(r'\bname: "([A-Za-z0-9_][A-Za-z0-9_.-]*)"')


# Packages that are test drivers/fixtures: no product package may depend on them.
TEST_PACKAGES = {"browser.controller.probe"}


def is_test_package(name):
    return name.startswith("testchild.") or name in TEST_PACKAGES


def forbidden(name):
    return name == "ui" or name.startswith("ui.") or name in FORBIDDEN_EXACT


class Unresolved(Exception):
    """The compiler could not explain a locked package, so the graph is unknown."""


def walk_workspace_chains(members, start):
    """Every dependency chain from `start`, through workspace members.

    Each chain is a list of names beginning with `start`. A fetched package ends
    its chain here; `blood pkg why` covers what it pulls in.
    """
    chains = []
    seen = {start}
    stack = [[start]]
    while stack:
        chain = stack.pop()
        for dep in members.get(chain[-1], []):
            extended = chain + [dep["name"]]
            chains.append(extended)
            if dep["kind"] == "workspace" and dep["name"] not in seen:
                seen.add(dep["name"])
                stack.append(extended)
    return chains


def chain_violations(headless, members, chain):
    """Rule violations for one chain, as (chain, reason) pairs."""
    out = []
    if chain[0] in headless and forbidden(chain[-1]):
        out.append((chain, "forbidden_dependency"))
    if chain[0] == "engine" and len(chain) == 2 and chain[1] in members:
        out.append((chain, "engine_workspace_dependency"))
    if "browser.desktop" in chain[1:]:
        out.append((chain, "forbidden_dependency"))
    if chain[0] == "browser.ipc" and len(chain) == 2:
        out.append((chain, "ipc_dependency"))
    if chain[0] == "browser.sandbox" and chain[1] != "browser.ipc":
        out.append((chain, "sandbox_dependency"))
    if chain[0] == "browser.renderer" and chain[-1] == "browser.controller":
        out.append((chain, "renderer_controller_dependency"))
    if not is_test_package(chain[0]) and any(is_test_package(n) for n in chain[1:]):
        out.append((chain, "test_child_dependency"))
    return out


def find_violations(graph, fetched_chains):
    """All violations as chains: workspace-walk chains plus fetched-dep chains."""
    members = {
        # Test code runs on the headless path too, so its dependencies count.
        m["name"]: m.get("deps", []) + m.get("test_deps", [])
        for m in graph["members"]
    }
    headless = [name for name in members if name not in NON_HEADLESS]

    chains = []
    for start in members:
        chains.extend(walk_workspace_chains(members, start))
    chains.extend(fetched_chains)

    violations = []
    renderer = "browser.renderer"
    if renderer in members and not any(
        d["name"] == "browser.sandbox" and d["kind"] == "workspace"
        for m in graph["members"] if m["name"] == renderer for d in m.get("deps", [])
    ):
        violations.append(([renderer], "missing_sandbox", "depgraph: missing_sandbox: browser.renderer"))
    lines = set()
    for chain in chains:
        for bad_chain, reason in chain_violations(headless, members, chain):
            line = f"depgraph: {reason}: " + " -> ".join(bad_chain)
            if line not in lines:
                lines.add(line)
                violations.append((bad_chain, reason, line))
    return violations, members


def fetched_names(root):
    lock = Path(root) / "package.lock"
    try:
        text = lock.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    seen = set()
    names = []
    for name in LOCK_NAME_RE.findall(text):
        if name not in seen:
            seen.add(name)
            names.append(name)
    return names


def unlocked_names(members, root):
    """Fetched dependencies that a manifest names but package.lock does not."""
    named = {dep["name"] for deps in members.values() for dep in deps if dep["kind"] != "workspace"}
    return sorted(named - set(fetched_names(root)))


def fetched_chains(root, compiler):
    """Dependency chains reported by `blood pkg why` for every locked name.

    Each chain is a list of package names whose first element is a workspace
    member. Raises Unresolved rather than skipping a name it cannot explain.
    """
    chains = []
    for name in fetched_names(root):
        result = common.run_child([compiler, "pkg", "why", name, "--json"], cwd=root)
        if result.returncode != 0:
            raise Unresolved(name)
        try:
            found = [chain["nodes"] for chain in json.loads(result.stdout)["chains"]]
        except (KeyError, TypeError, ValueError):
            raise Unresolved(name) from None
        if not found or not all(found):
            raise Unresolved(name)
        chains.extend(found)
    return chains


def run_check(out_path, root=None):
    root = Path(root) if root else common.ROOT
    Path(out_path).unlink(missing_ok=True)
    compiler = common.compiler_path()
    result = common.run_child([compiler, "pkg", "graph", "--json"], cwd=root)
    if result.returncode != 0:
        print(
            f"depgraph: compiler_failed: blood pkg graph exited with status {result.returncode}",
            file=sys.stderr,
        )
        return 2
    try:
        graph = json.loads(result.stdout.decode("utf-8", "replace"))
        member_names = [m["name"] for m in graph["members"]]
    except (KeyError, TypeError, ValueError, UnicodeDecodeError):
        print("depgraph: compiler_failed: blood pkg graph produced unreadable output", file=sys.stderr)
        return 2

    try:
        fetched = fetched_chains(root, compiler)
    except Unresolved as e:
        print(f"depgraph: compiler_failed: cannot explain locked package {e}", file=sys.stderr)
        return 2
    violations, members = find_violations(graph, fetched)
    if violations:
        for _, _, line in violations:
            print(line, file=sys.stderr)
        return 1
    unlocked = unlocked_names(members, root)
    if unlocked:
        print(f"depgraph: unlocked_dependency: {', '.join(unlocked)}; run blood pkg lock", file=sys.stderr)
        return 2

    cases = [
        {
            "id": f"graph-{name}",
            "requirement": "E00-REQ-04",
            "expected": "no forbidden dependency on the headless path",
            "observed": members[name],
            "outcome": "passed",
        }
        for name in member_names
    ]
    common.write_report(
        out_path, "depgraph", "passed", cases, graph=members
    )
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="depgraph.py", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check", help="reject UI packages on the headless path")
    check.add_argument("--root", help="workspace directory (default the repository root)")
    check.add_argument("--out", help="report path (default out/depgraph.json)")
    args = parser.parse_args(argv)
    common.exit_on_signals()
    out_path = Path(args.out) if args.out else common.ROOT / "out" / "depgraph.json"
    return run_check(out_path, root=Path(args.root) if args.root else None)


if __name__ == "__main__":
    sys.exit(main())
