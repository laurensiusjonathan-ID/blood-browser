"""Unit tests for tools/toolchain.py (E00-S1).

Negative cases run with SYNTHETIC_SECRET in the environment and assert that
the marker never reaches toolchain.py's stdout or stderr, and that no probe
report is written.
"""

import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import toolchain  # noqa: E402

TOOLCHAIN = ROOT / "tools" / "toolchain.py"
MARKER = "marker-7f3a"
FAKE_VERSION_OK = "blood 0.0.30 (#b47e811c, store vintage #0a10e4f8)"
FAKE_VERSION_OLD = "blood 0.0.29 (x)"


def platform_key():
    system = platform.system()
    machine = platform.machine()
    if system == "Linux" and machine == "x86_64":
        return "linux-x86_64"
    if system == "Darwin" and machine == "arm64":
        return "macos-arm64"
    raise unittest.SkipTest(f"unsupported platform {system} {machine}")


def child_env():
    env = os.environ.copy()
    env["SYNTHETIC_SECRET"] = MARKER
    return env


def run_toolchain(*args):
    return subprocess.run(
        [sys.executable, str(TOOLCHAIN), *args],
        cwd=str(ROOT),
        env=child_env(),
        capture_output=True,
        timeout=300,
    )


def write_fake_compiler(directory, version_line, extra_lines=()):
    path = directory / "blood"
    lines = ["#!/bin/sh", f'echo "{version_line}"']
    lines.extend(extra_lines)
    path.write_text("\n".join(lines) + "\n")
    path.chmod(0o755)
    return path


class ToolchainTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="toolchain-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.report = self.tmp / "toolchain.json"

    def assert_no_leak(self, result):
        stdout = result.stdout.decode("utf-8", "replace")
        stderr = result.stderr.decode("utf-8", "replace")
        self.assertNotIn(MARKER, stdout, "secret marker leaked to stdout")
        self.assertNotIn(MARKER, stderr, "secret marker leaked to stderr")
        self.assertNotIn("SYNTHETIC_SECRET", stdout)
        self.assertNotIn("SYNTHETIC_SECRET", stderr)

    def assert_no_report(self):
        self.assertFalse(self.report.exists(), "a failed probe must not write a report")

    def test_missing_compiler_exits_3(self):
        result = run_toolchain(
            "probe", "--compiler", str(self.tmp / "no-such-blood"), "--out", str(self.report)
        )
        self.assertEqual(result.returncode, 3)
        stderr = result.stderr.decode("utf-8", "replace")
        self.assertIn("compiler_missing", stderr)
        self.assertIn("0.0.30", stderr)
        self.assert_no_leak(result)
        self.assert_no_report()

    def test_wrong_version_exits_4(self):
        fake = write_fake_compiler(
            self.tmp, FAKE_VERSION_OLD, extra_lines=['echo "$SYNTHETIC_SECRET"']
        )
        result = run_toolchain("probe", "--compiler", str(fake), "--out", str(self.report))
        self.assertEqual(result.returncode, 4)
        stderr = result.stderr.decode("utf-8", "replace")
        self.assertIn("compiler_version_mismatch", stderr)
        self.assertIn("expected 0.0.30, found 0.0.29", stderr)
        self.assertNotIn(FAKE_VERSION_OLD, stderr)
        self.assert_no_leak(result)
        self.assert_no_report()

    def test_missing_receipt_exits_5(self):
        fake = write_fake_compiler(self.tmp, FAKE_VERSION_OK)
        result = run_toolchain("probe", "--compiler", str(fake), "--out", str(self.report))
        self.assertEqual(result.returncode, 5)
        self.assertIn("integrity_unverified", result.stderr.decode("utf-8", "replace"))
        self.assert_no_leak(result)
        self.assert_no_report()

    def test_corrupted_receipt_exits_5(self):
        fake = write_fake_compiler(self.tmp, FAKE_VERSION_OK)
        receipt = {
            "version": "0.0.30",
            "platform": platform_key(),
            "url": "https://example.invalid/blood.tar.gz",
            "archive_sha256": "0" * 64,
            "blood_sha256": "1" * 64,
        }
        (self.tmp / "receipt.json").write_text(json.dumps(receipt))
        result = run_toolchain("probe", "--compiler", str(fake), "--out", str(self.report))
        self.assertEqual(result.returncode, 5)
        self.assertIn("integrity_unverified", result.stderr.decode("utf-8", "replace"))
        self.assert_no_leak(result)
        self.assert_no_report()

    def test_non_object_receipt_exits_5(self):
        fake = write_fake_compiler(self.tmp, FAKE_VERSION_OK)
        (self.tmp / "receipt.json").write_text("[]")
        result = run_toolchain("probe", "--compiler", str(fake), "--out", str(self.report))
        self.assertEqual(result.returncode, 5)
        self.assertIn("integrity_unverified", result.stderr.decode("utf-8", "replace"))
        self.assert_no_leak(result)
        self.assert_no_report()

    def test_probe_accepts_a_relative_compiler_path(self):
        relative = Path(".toolchain") / "0.0.30" / "blood"
        if not (ROOT / relative).is_file():
            self.skipTest(".toolchain/0.0.30 is not installed; run tools/toolchain.py install")
        result = run_toolchain("probe", "--compiler", str(relative), "--out", str(self.report))
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))

    def test_install_checksum_mismatch_exits_5(self):
        key = platform_key()
        payload = self.tmp / "payload"
        payload.mkdir()
        (payload / "not-blood").write_text("decoy\n")
        archive = self.tmp / "blood-bad.tar.gz"
        with tarfile.open(archive, "w:gz") as tf:
            tf.add(payload / "not-blood", arcname="not-blood")
        pin = {
            "version": "9.9.9",
            "tag": "v9.9.9",
            "archives": {
                key: {
                    "url": archive.as_uri(),
                    "sha256": "2" * 64,
                }
            },
        }
        pin_path = self.tmp / "pin.json"
        pin_path.write_text(json.dumps(pin))
        target = ROOT / ".toolchain" / "9.9.9"
        self.addCleanup(shutil.rmtree, target, True)
        result = run_toolchain("install", "--pin", str(pin_path))
        self.assertEqual(result.returncode, 5)
        stderr = result.stderr.decode("utf-8", "replace")
        self.assertIn("checksum_mismatch", stderr)
        self.assertIn("2" * 64, stderr)
        self.assert_no_leak(result)
        self.assertFalse(target.exists(), "checksum mismatch must leave nothing installed")

    def fake_install(self, script):
        """A toolchain whose receipt is valid but whose compiler is `script`."""
        pin, key = toolchain.load_pin(), platform_key()
        target = self.tmp / pin["version"]
        (target / "std-store").mkdir(parents=True)
        (target / "std-store" / "std.bin").write_text("std\n")
        blood = target / "blood"
        blood.write_text(f'#!/bin/sh\nif [ "$1" = --version ]; then echo "{FAKE_VERSION_OK}"; exit; fi\n{script}\n')
        blood.chmod(0o755)
        receipt = {
            "version": pin["version"],
            "platform": key,
            "url": pin["archives"][key]["url"],
            "archive_sha256": pin["archives"][key]["sha256"],
            "blood_sha256": toolchain.sha256_file(blood),
            "tree_sha256": toolchain.tree_sha256(target),
        }
        (target / "receipt.json").write_text(json.dumps(receipt))
        return target, pin, key

    def probe_exit(self, **patches):
        """Runs the probe in this process, on a toolchain under self.tmp."""
        with mock.patch.multiple(toolchain, TOOLCHAIN_DIR=self.tmp, **patches):
            with self.assertRaises(SystemExit) as stopped:
                toolchain.main(["probe", "--out", str(self.report)])
        return stopped.exception.code

    def test_receipt_covers_every_installed_file(self):
        target, pin, key = self.fake_install("exit 1")
        self.assertTrue(toolchain.receipt_ok(target, pin, key))
        std = target / "std-store" / "std.bin"
        std.write_text("altered\n")
        self.assertFalse(toolchain.receipt_ok(target, pin, key))
        std.unlink()
        self.assertFalse(toolchain.receipt_ok(target, pin, key))

    def test_altered_installed_compiler_never_runs(self):
        target, _, _ = self.fake_install("exit 1")
        ran = self.tmp / "ran"
        (target / "blood").write_text(f'#!/bin/sh\ntouch "{ran}"\necho "{FAKE_VERSION_OK}"\n')
        self.assertEqual(self.probe_exit(), 5)
        self.assertFalse(ran.exists(), "an altered compiler was run")

    def test_compiler_that_is_not_a_program_exits_3(self):
        junk = self.tmp / "blood"
        junk.write_bytes(b"\x00\x01\x02 not a program")
        junk.chmod(0o755)
        result = run_toolchain("probe", "--compiler", str(junk), "--out", str(self.report))
        self.assertEqual(result.returncode, 3)
        stderr = result.stderr.decode("utf-8", "replace")
        self.assertIn("compiler_not_runnable", stderr)
        self.assertNotIn("Traceback", stderr)
        self.assertNotIn(str(self.tmp), stderr)
        self.assert_no_report()

    def test_two_different_binaries_exit_7(self):
        # `build -o BINARY`: same output both times, but a different file.
        self.fake_install(
            'printf \'#!/bin/sh\\n# %s\\nprintf "blood-probe 1\\\\nchecksum 2426689733\\\\n"\\n\' "$$" > "$3"\n'
            'chmod +x "$3"'
        )
        with mock.patch.object(toolchain, "die", side_effect=toolchain.die) as died:
            self.assertEqual(self.probe_exit(), 7)
        self.assertIn("binary_mismatch", died.call_args[0][1])
        self.assert_no_report()

    def test_unreadable_pin_removes_the_old_report(self):
        self.report.write_text('{"outcome": "passed"}')
        bad = self.tmp / "pin.json"
        bad.write_text("{")
        owner = sys.modules[toolchain.load_pin.__module__]
        with mock.patch.object(owner, "PIN_PATH", bad):
            self.assertEqual(self.probe_exit(), 1)
        self.assert_no_report()

    def test_timeout_kills_what_the_child_started(self):
        pid_file = self.tmp / "pid"
        owner = sys.modules[toolchain.run_child.__module__]
        with mock.patch.object(owner, "CHILD_TIMEOUT_S", 1):
            with self.assertRaises(subprocess.TimeoutExpired):
                toolchain.run_child(["/bin/sh", "-c", f'sleep 60 & echo $! > "{pid_file}"; wait'], cwd=self.tmp)
        self.assert_gone(int(pid_file.read_text()))

    def assert_gone(self, pid):
        for _ in range(50):
            state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout
            if not state.strip() or state.strip().startswith("Z"):
                return
            time.sleep(0.05)
        self.fail("a child outlived its parent")

    def test_terminating_the_probe_stops_its_child(self):
        pid_file = self.tmp / "pid"
        script = (
            "import sys; sys.path.insert(0, sys.argv[1]); import toolchain; toolchain.exit_on_signals(); "
            "toolchain.run_child(['/bin/sh', '-c', 'echo $$ > \"$0\"; exec sleep 60', sys.argv[2]], cwd='/')"
        )
        parent = subprocess.Popen([sys.executable, "-c", script, str(ROOT / "tools"), str(pid_file)])
        self.addCleanup(parent.kill)
        deadline = time.monotonic() + 10
        while not (pid_file.exists() and pid_file.read_text().strip()) and time.monotonic() < deadline:
            time.sleep(0.02)
        parent.terminate()
        self.assertEqual(parent.wait(timeout=10), 128 + 15)
        self.assert_gone(int(pid_file.read_text()))

    def test_timeout_is_not_held_by_a_process_that_left_the_group(self):
        escape = "import os, time; os.setsid(); time.sleep(6)"
        owner = sys.modules[toolchain.run_child.__module__]
        start = time.monotonic()
        with mock.patch.object(owner, "CHILD_TIMEOUT_S", 1):
            with self.assertRaises(subprocess.TimeoutExpired):
                toolchain.run_child(
                    ["/bin/sh", "-c", '"$0" -c "$1" & wait', sys.executable, escape], cwd=self.tmp
                )
        self.assertLess(time.monotonic() - start, 4)

    def test_probe_passes_with_installed_toolchain(self):
        installed = ROOT / ".toolchain" / "0.0.30" / "blood"
        if not installed.is_file():
            self.skipTest(".toolchain/0.0.30 is not installed; run tools/toolchain.py install")
        result = run_toolchain("probe", "--out", str(self.report))
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))
        self.assert_no_leak(result)
        report = json.loads(self.report.read_text())
        self.assertEqual(report["schema"], 1)
        self.assertEqual(report["check"], "toolchain")
        self.assertEqual(report["outcome"], "passed")
        self.assertTrue(report["identical"])
        self.assertEqual(report["compiler"]["version"], "0.0.30")
        self.assertEqual(len(report["runs"]), 2)
        self.assertEqual(
            report["runs"][0]["output_sha256"], report["runs"][1]["output_sha256"]
        )
        self.assertEqual(report["output"], "blood-probe 1\nchecksum 2426689733\n")


if __name__ == "__main__":
    unittest.main()
