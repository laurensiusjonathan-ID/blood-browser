"""Final-round review fixes (PR #9 second pass, findings A-C, E00-S8).

A: the harness must only report and stop renderer processes that appeared
   during its own run, never ones that predate it (another session's).
B: a failed cache-directory clean-up must not lose the reports or change the
   exit code.
C: a macOS TCC denial must not report finished or already-failing desktop
   series as untested.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))

import baseline  # noqa: E402
import baseline_origin as bo  # noqa: E402
import baseline_runs as br  # noqa: E402
import baseline_stats as bs  # noqa: E402
import baseline_sys as bsys  # noqa: E402
import common  # noqa: E402
import test_baseline as tb  # noqa: E402

W, H = tb.W, tb.H
EXPECTED_SHA = tb.EXPECTED_SHA


def _wait_for_pids(paths, want, timeout=5.0):
    found = []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        found = bsys.live_processes_of(paths) or []
        if all(pid in found for pid in want):
            return found
        time.sleep(0.05)
    return found


def _kill_quiet(pid):
    try:
        os.kill(pid, 9)
    except (ProcessLookupError, PermissionError):
        pass


class FindingANewProcessesOnlyTests(unittest.TestCase):
    """Finding A: a renderer from another session at the same path survives."""

    def test_only_processes_started_after_before_list_reported_and_stopped(self):
        source = shutil.which("sleep")
        if not source:
            self.skipTest("no sleep binary")
        with tempfile.TemporaryDirectory(prefix="baseline-before-") as tmp:
            exe = Path(tmp) / "sleepy-renderer"
            shutil.copyfile(source, exe)
            exe.chmod(0o755)
            early = subprocess.Popen(
                [str(exe), "30"], stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            late = None
            try:
                found = _wait_for_pids([exe], [early.pid])
                self.assertIn(early.pid, found, "early process never appeared in ps")

                before = bsys.live_processes_of([exe])
                self.assertIsNotNone(before)
                self.assertIn(early.pid, before)

                late = subprocess.Popen(
                    [str(exe), "30"], stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
                _wait_for_pids([exe], [late.pid])

                new_pids = bsys.new_processes_of([exe], before)
                self.assertEqual(new_pids, [late.pid], "only the new process is a leftover")

                killed = bsys.stop_processes_of(exe, keep=before)
                self.assertEqual(killed, [late.pid])
                self.assertEqual(late.poll(), -9, "new leftover must have been SIGKILLed")
                self.assertIsNone(early.poll(), "pre-existing process must survive")
            finally:
                for pid in (early.pid, late.pid if late else None):
                    if pid is not None:
                        _kill_quiet(pid)
                early.wait()

    def test_none_before_list_invalidates_run_and_kills_nothing(self):
        with mock.patch.object(bsys, "live_processes_of", return_value=None):
            self.assertIsNone(bsys.new_processes_of(["/tmp/any"], None))
            self.assertEqual(bsys.stop_processes_of("/tmp/any", keep=None), [])
        with mock.patch.object(bsys, "live_processes_of", return_value=[101, 102]):
            self.assertIsNone(bsys.new_processes_of(["/tmp/any"], None))
            self.assertEqual(bsys.stop_processes_of("/tmp/any", keep=()), [101, 102])
        with mock.patch.object(bsys, "live_processes_of", return_value=None):
            self.assertIsNone(bsys.new_processes_of(["/tmp/any"], [101]))


if __name__ == "__main__":
    unittest.main()
