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
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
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
