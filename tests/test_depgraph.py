"""Unit tests for tools/depgraph.py (E00-S2).

Each test builds a temporary workspace with local stand-in packages only, so
nothing touches the network. Tests skip when the pinned compiler is absent.
"""

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import common  # noqa: E402
import depgraph  # noqa: E402

DEPGRAPH = ROOT / "tools" / "depgraph.py"


def manifest(name, deps=(), entry=None):
    lines = ["Package {", f'    name: "{name}"']
    if entry:
        lines.append(f'    entry: "{entry}"')
    lines.append("    caps: []")
    if deps:
        declared = " ".join(f'Dep {{ name: "{dep}" }}' for dep in deps)
        lines.append(f"    deps: [{declared}]")
    lines.append("}")
    return "\n".join(lines) + "\n"


class DepgraphTestCase(unittest.TestCase):
    def setUp(self):
        compiler = common.TOOLCHAIN_DIR / common.load_pin()["version"] / "blood"
        if not compiler.is_file():
            self.skipTest("pinned compiler not installed; run tools/toolchain.py install")

    def make_workspace(self, members, broken=None):
        """members: {package_name: (deps, entry)}; broken: a member whose
        package.blood is replaced with invalid syntax."""
        base = Path(tempfile.mkdtemp(prefix="depgraph-test-"))
        self.addCleanup(shutil.rmtree, base, True)
        root = base / "ws"
        root.mkdir()
        dirs = []
        for name, (deps, entry) in members.items():
            member = root / name.replace(".", "_")
            member.mkdir()
            text = manifest(name, deps, entry)
            if broken == name:
                text = "Package { name: broken\n"
            (member / "package.blood").write_text(text)
            dirs.append(member.name)
        (root / "workspace.blood").write_text(
            "Workspace { members: [" + ", ".join(f'"{d}"' for d in dirs) + "] }\n"
        )
        return root

    def run_check(self, root):
        return subprocess.run(
            [
                sys.executable,
                str(DEPGRAPH),
                "check",
                "--root",
                str(root),
                "--out",
                str(root.parent / "report.json"),
            ],
            cwd=str(ROOT),
            env=common.child_env(),
            capture_output=True,
            timeout=120,
        )

    def test_direct_ui_dependency_is_rejected(self):
        root = self.make_workspace(
            {
                "browser.headless": (["ui"], "browser.headless.main"),
                "ui": ([], None),
                "engine": ([], None),
            }
        )
        result = self.run_check(root)
        self.assertEqual(result.returncode, 1)
        stderr = result.stderr.decode("utf-8", "replace")
        self.assertIn("depgraph: forbidden_dependency: browser.headless -> ui", stderr)
        self.assertFalse((root.parent / "report.json").exists(), "a violation writes no report")

    def test_transitive_ui_dependency_is_rejected_with_the_chain(self):
        root = self.make_workspace(
            {
                "browser.headless": (["helper"], "browser.headless.main"),
                "helper": (["ui.app"], None),
                "ui.app": ([], None),
                "engine": ([], None),
            }
        )
        result = self.run_check(root)
        self.assertEqual(result.returncode, 1)
        stderr = result.stderr.decode("utf-8", "replace")
        self.assertIn(
            "depgraph: forbidden_dependency: browser.headless -> helper -> ui.app", stderr
        )

    def write_headless(self, root, dep):
        (root / "browser_headless" / "package.blood").write_text(
            'Package { name: "browser.headless", entry: "browser.headless.main", deps: [' + dep + "] }\n"
        )

    def test_unlocked_fetched_ui_dependency_is_rejected(self):
        root = self.make_workspace({"browser.headless": ([], None), "engine": ([], None)})
        self.write_headless(root, 'Dep { name: "ui", source: .Blood, allow_ffi: true }')
        self.assertFalse((root / "package.lock").exists())
        result = self.run_check(root)
        self.assertEqual(result.returncode, 1)
        self.assertIn("browser.headless -> ui", result.stderr.decode("utf-8", "replace"))

    def test_unlocked_fetched_dependency_is_not_trusted(self):
        # Its own name is harmless; what it brings in is unknown until it is locked.
        root = self.make_workspace({"browser.headless": ([], None), "engine": ([], None)})
        self.write_headless(root, 'Dep { name: "vt", source: .Blood }')
        result = self.run_check(root)
        self.assertEqual(result.returncode, 2)
        self.assertIn("unlocked_dependency: vt", result.stderr.decode("utf-8", "replace"))
        self.assertFalse((root.parent / "report.json").exists())

    def test_test_dependencies_follow_the_same_rules(self):
        root = self.make_workspace({"browser.headless": ([], None), "engine": ([], None), "ui": ([], None)})
        package = root / "browser_headless" / "package.blood"
        for dep, status, reason in (
            ('Dep { name: "ui" }', 1, "browser.headless -> ui"),
            ('Dep { name: "vt", source: .Blood }', 2, "unlocked_dependency: vt"),
        ):
            package.write_text('Package { name: "browser.headless", caps: [], test_deps: [' + dep + "] }\n")
            result = self.run_check(root)
            self.assertEqual(result.returncode, status, dep)
            self.assertIn(reason, result.stderr.decode("utf-8", "replace"))

    def test_engine_rule_covers_workspace_members_only(self):
        members = {"engine": [{"name": "color", "kind": "blood"}], "helper": []}
        graph = {"members": [{"name": n, "deps": d} for n, d in members.items()]}
        self.assertEqual(depgraph.find_violations(graph, [["engine", "color"]])[0], [])
        graph["members"][0]["deps"].append({"name": "helper", "kind": "workspace"})
        found = depgraph.find_violations(graph, [])[0]
        self.assertEqual([v[1] for v in found], ["engine_workspace_dependency"])

    def test_unresolvable_locked_package_fails_closed_and_clears_the_old_report(self):
        root = self.make_workspace({"engine": ([], None)})
        (root / "package.lock").write_text('Lock { deps: [ LockedDep { name: "ghost" } ] }\n')
        (root.parent / "report.json").write_text('{"outcome": "passed"}')
        result = self.run_check(root)
        self.assertEqual(result.returncode, 2)
        self.assertIn("compiler_failed", result.stderr.decode("utf-8", "replace"))
        self.assertFalse((root.parent / "report.json").exists())

    def test_clean_graph_passes_and_writes_the_graph_report(self):
        import json

        root = self.make_workspace(
            {
                "browser.headless": (["engine"], "browser.headless.main"),
                "browser.desktop": (["engine"], "browser.desktop.main"),
                "engine": ([], None),
                "bloodwright": ([], None),
                "probe": ([], None),
            }
        )
        result = self.run_check(root)
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))
        self.assertEqual(result.stderr, b"")
        report = json.loads((root.parent / "report.json").read_text())
        self.assertEqual(report["schema"], 1)
        self.assertEqual(report["check"], "depgraph")
        self.assertEqual(report["outcome"], "passed")
        self.assertEqual(
            sorted(report["graph"]),
            ["bloodwright", "browser.desktop", "browser.headless", "engine", "probe"],
        )

    def test_desktop_ui_dependency_is_allowed(self):
        root = self.make_workspace(
            {
                "browser.desktop": (["ui"], "browser.desktop.main"),
                "browser.headless": (["engine"], "browser.headless.main"),
                "ui": ([], None),
                "engine": ([], None),
            }
        )
        result = self.run_check(root)
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))
        self.assertEqual(result.stderr, b"")

    def test_engine_must_not_depend_on_a_workspace_member(self):
        root = self.make_workspace(
            {
                "engine": (["helper"], None),
                "helper": ([], None),
            }
        )
        result = self.run_check(root)
        self.assertEqual(result.returncode, 1)
        stderr = result.stderr.decode("utf-8", "replace")
        self.assertIn("depgraph: engine_workspace_dependency: engine -> helper", stderr)

    def test_codec_must_not_depend_on_anything(self):
        root = self.make_workspace({"browser.ipc": (["engine"], None), "engine": ([], None)})
        result = self.run_check(root)
        self.assertEqual(result.returncode, 1)
        self.assertIn(
            "depgraph: ipc_dependency: browser.ipc -> engine",
            result.stderr.decode("utf-8", "replace"),
        )

    def test_renderer_requires_sandbox_and_sandbox_can_only_use_ipc(self):
        root = self.make_workspace({
            "browser.renderer": (["browser.controller"], None),
            "browser.sandbox": (["browser.controller"], None),
            "browser.controller": ([], None),
        })
        result = self.run_check(root)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"missing_sandbox", result.stderr)
        self.assertIn(b"sandbox_dependency", result.stderr)
        self.assertIn(b"renderer_controller_dependency", result.stderr)

    def test_production_must_not_depend_on_a_test_child(self):
        root = self.make_workspace(
            {"browser.controller": (["testchild.ipc"], None), "testchild.ipc": ([], None)}
        )
        result = self.run_check(root)
        self.assertEqual(result.returncode, 1)
        self.assertIn(
            "depgraph: test_child_dependency: browser.controller -> testchild.ipc",
            result.stderr.decode("utf-8", "replace"),
        )

    def test_production_must_not_depend_on_controller_probe(self):
        root = self.make_workspace(
            {
                "browser.headless": (["browser.controller.probe"], "browser.headless.main"),
                "browser.controller.probe": (["browser.controller"], "browser.controller.probe.main"),
                "browser.controller": ([], None),
            }
        )
        result = self.run_check(root)
        self.assertEqual(result.returncode, 1)
        self.assertIn(
            "depgraph: test_child_dependency: browser.headless -> browser.controller.probe",
            result.stderr.decode("utf-8", "replace"),
        )

    def test_compiler_failure_exits_2_with_the_status_only(self):
        root = self.make_workspace({"engine": ([], None)}, broken="engine")
        result = self.run_check(root)
        self.assertEqual(result.returncode, 2)
        stderr = result.stderr.decode("utf-8", "replace")
        self.assertIn("depgraph: compiler_failed", stderr)
        self.assertIn("status 1", stderr)


if __name__ == "__main__":
    unittest.main()
