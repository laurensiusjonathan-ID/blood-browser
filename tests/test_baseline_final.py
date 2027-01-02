"""Final-round review fixes (PR #9 second pass, findings A-C, E00-S8).

A: the harness must only report and stop renderer processes that appeared
   during its own run, never ones that predate it (another session's).
B: a failed cache-directory clean-up must not lose the reports or change the
   exit code.
C: a macOS TCC denial must not report finished or already-failing desktop
   series as untested.
"""

import contextlib
import json
import os
import shutil
import signal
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
        with mock.patch.object(bsys, "live_processes_of", return_value=[101, 102]), \
                mock.patch.object(bsys.os, "kill") as kill:
            self.assertIsNone(bsys.new_processes_of(["/tmp/any"], None))
            kill.assert_not_called()
            self.assertEqual(bsys.stop_processes_of("/tmp/any", keep=()), [101, 102])
            self.assertEqual(
                kill.call_args_list,
                [mock.call(101, signal.SIGKILL), mock.call(102, signal.SIGKILL)],
            )
            # A pid in keep predates the run: it must get no signal at all.
            self.assertEqual(bsys.stop_processes_of("/tmp/any", keep=(101,)), [102])
            self.assertEqual(
                kill.call_args_list,
                [mock.call(101, signal.SIGKILL), mock.call(102, signal.SIGKILL),
                 mock.call(102, signal.SIGKILL)],
            )
        with mock.patch.object(bsys, "live_processes_of", return_value=None):
            self.assertIsNone(bsys.new_processes_of(["/tmp/any"], [101]))

    def test_none_keep_never_scans_or_signals_even_when_a_process_matches(self):
        with mock.patch.object(bsys, "live_processes_of", return_value=[4242]) as scan, \
                mock.patch.object(os, "kill") as kill:
            self.assertEqual(bsys.stop_processes_of("/tmp/fake-renderer", keep=None), [])
            scan.assert_not_called()
            kill.assert_not_called()


def _fake_host(os_key="linux"):
    return {
        "os": os_key, "os_version": "test", "arch": "x86_64" if os_key == "linux" else "arm64",
        "cpu": "c", "memory_bytes": 1, "revision": "0" * 40, "git_dirty": False,
        "pin_valid": True, "pin_version": "0.0.30", "baseline_eligible": True,
        "device_class": "d", "device_note": "n", "frame_kind": "f", "thresholds": "t",
    }


class FindingBCacheCleanupTests(unittest.TestCase):
    """Finding B: a failing cache clean-up must not lose the reports."""

    fake_bins = {"renderer": Path("/tmp/r"), "altered": Path("/tmp/a"), "desktop": Path("/tmp/d")}
    fake_origin = {"id": "frame-origin-desktop", "requirement": "E00-REQ-22", "expected": "ok",
                   "observed": {}, "outcome": "passed"}
    fake_x11 = SimpleNamespace(X11=lambda: SimpleNamespace(close=lambda: None))

    @staticmethod
    def _spy_mkdtemp():
        cache_dirs = []

        real_mkdtemp = tempfile.mkdtemp

        def spy_mkdtemp(*args, **kwargs):
            path = real_mkdtemp(*args, **kwargs)
            if kwargs.get("prefix") == "baseline-cache-":
                cache_dirs.append(path)
            return path

        return spy_mkdtemp, cache_dirs

    def _run_desktop_smoke(self, out_dir, spy_mkdtemp, cache_dirs, fail_rmdir):
        """Run a canned desktop smoke; with fail_rmdir, os.rmdir under the cache
        directory raises OSError ENOTEMPTY, the failure mode from finding B."""
        real_rmdir = os.rmdir

        def failing_rmdir(path, *args, **kwargs):
            cache = cache_dirs[-1] if cache_dirs else None
            p = str(path)
            if cache is not None and (p == cache or p.startswith(cache + os.sep)):
                raise OSError(39, "Directory not empty")
            return real_rmdir(path, *args, **kwargs)

        def startup_ok(i, *a, **k):
            return tb._valid_sample("desktop_startup", attempt=i)

        def memory_ok(i, *a, **k):
            return tb._valid_sample("desktop_memory", attempt=i)

        patches = [
            mock.patch.object(common, "os_key", return_value="linux"),
            mock.patch.object(common, "platform_info",
                              return_value={"os": "linux", "arch": "x86_64", "os_version": "6.8"}),
            mock.patch.dict(os.environ, {baseline.XVFB_GUARD: "1"}),
            mock.patch.dict(sys.modules, {"x11": self.fake_x11}),
            mock.patch.object(baseline.fp, "set_linux_scale"),
            mock.patch.object(bsys, "collect_host_info", return_value=_fake_host("linux")),
            mock.patch.object(baseline, "build_binaries", return_value=self.fake_bins),
            mock.patch.object(bo, "run_frame_origin_desktop", return_value=self.fake_origin),
            mock.patch.object(br, "run_desktop_startup_once", side_effect=startup_ok),
            mock.patch.object(br, "run_desktop_memory_once", side_effect=memory_ok),
            mock.patch.object(tempfile, "mkdtemp", spy_mkdtemp),
            mock.patch("builtins.print"),
        ]
        if fail_rmdir:
            patches.append(mock.patch.object(os, "rmdir", side_effect=failing_rmdir))
        with contextlib.ExitStack() as stack:
            for p in patches:
                stack.enter_context(p)
            return baseline.run_baseline(SimpleNamespace(
                modes="desktop", runs=3, settle=2, out=out_dir,
                renderer=None, desktop_bin=None, headless_bin=None,
            ))

    def test_failed_cache_cleanup_keeps_reports_and_exit_code(self):
        spy_mkdtemp, cache_dirs = self._spy_mkdtemp()
        with tempfile.TemporaryDirectory(prefix="baseline-clnfail-") as tmp:
            try:
                code = self._run_desktop_smoke(Path(tmp), spy_mkdtemp, cache_dirs, fail_rmdir=True)
                self.assertEqual(code, 0)
                self.assertEqual(len(cache_dirs), 1, "cache dir was not created")
                self.assertTrue(Path(cache_dirs[0]).exists(), "clean-up must actually have failed")
                raw = json.loads((Path(tmp) / "baseline_raw.json").read_text())
                rep = json.loads((Path(tmp) / "baseline.json").read_text())
                self.assertEqual(len(raw["groups"]["linux_desktop"]["raw_samples"]["startup"]), 3)
                self.assertEqual(len(rep["groups"]["linux_desktop"]["raw_samples"]["startup"]), 3)
                self.assertEqual(bs.verify_report_stats(rep), [])
            finally:
                if cache_dirs:
                    shutil.rmtree(cache_dirs[0], ignore_errors=True)

    def test_cache_dir_removed_after_normal_run(self):
        spy_mkdtemp, cache_dirs = self._spy_mkdtemp()
        with tempfile.TemporaryDirectory(prefix="baseline-clnok-") as tmp:
            code = self._run_desktop_smoke(Path(tmp), spy_mkdtemp, cache_dirs, fail_rmdir=False)
            self.assertEqual(code, 0)
            self.assertEqual(len(cache_dirs), 1)
            self.assertFalse(Path(cache_dirs[0]).exists(), "cache dir must be removed in the normal case")
            rep = json.loads((Path(tmp) / "baseline.json").read_text())
            self.assertEqual(bs.verify_report_stats(rep), [])


if __name__ == "__main__":
    unittest.main()
