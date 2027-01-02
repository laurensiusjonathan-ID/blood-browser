"""Independent checks of the S7 grader. No OS or compiler dependencies."""

import errno
import os
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import common
import sandbox_probe as probe


def record(code=0, **changes):
    return dict(dict(status=0, clean=True, live_peer=True, connected=False, unchanged=True, errno=code), **changes)


class SandboxChecks(unittest.TestCase):
    def test_denial_requires_a_working_control(self):
        for op in ("marker", "socket_inet", "setpgid", "ptrace"):
            denied = record(errno.EACCES if op == "marker" else errno.EPERM)
            self.assertEqual(probe.operation(op, denied, record(), True)["outcome"], "passed")
            self.assertNotEqual(probe.operation(op, denied, denied, True)["outcome"], "passed")
        skipped = probe.operation("fork", record(errno.EPERM), record(None), True)
        self.assertEqual(common.overall([skipped, {"outcome": "passed"}]), "untested")

    def test_other_errors_are_not_denials(self):
        for code in (None, -1, 0, errno.ENOENT, errno.EBADF, errno.EPERM):
            self.assertEqual(probe.operation("marker", record(code), record(), True)["outcome"], "failed")

    def test_outside_evidence_overrules_claim(self):
        for change in (dict(clean=False), dict(unchanged=False), dict(connected=True), dict(status=3)):
            bad = record(errno.EPERM, **change)
            self.assertEqual(probe.operation("connect", bad, record(connected=True), True)["outcome"], "failed")
        self.assertNotEqual(probe.operation("connect", record(errno.EPERM), record(), True)["outcome"], "passed")

    def test_refusal_must_be_before_any_dispatch_and_reaped(self):
        row = dict(fault="unconfined", sent=0, dispatched=0, gone=True)
        self.assertTrue(probe.refused(row))
        for change in (dict(sent=1), dict(dispatched=1), dict(gone=False), dict(fault="spawn")):
            self.assertFalse(probe.refused(dict(row, **change)))

    def test_injection_counts_loader_calls_and_detects_even_failed_reads(self):
        lines = ["openat(loader)", "openat(grant)", "read(10, ...)", "read(0, ...) = -1", "readv(0, ...)"]
        self.assertEqual(probe.occurrence(lines, "openat(grant"), "openat:error=EPERM:when=2")
        self.assertIsNone(probe.occurrence(lines, "prctl("))
        self.assertEqual(probe.stdin_reads(lines), 2)

    def test_network_use_needs_external_calibration(self):
        for op in ("sendto", "bind", "listen"):
            control = record(network_effect=op)
            denied = record(errno.EPERM)
            self.assertEqual(probe.operation(op, denied, control, True)["outcome"], "passed")
            self.assertEqual(probe.operation(op, denied, record(), True)["outcome"], "failed")
            denied["network_effect"] = op
            self.assertEqual(probe.operation(op, denied, control, True)["outcome"], "failed")

    def test_helper_must_stop_at_a_calibrated_fork(self):
        def grade(stage="fork", control_stage="attach", code=errno.EPERM, calibrated=True):
            return probe.operation("helper_attach", record(errno.EPERM, stage=stage),
                                   record(code, stage=control_stage), False, fork_calibrated=calibrated)

        self.assertEqual(grade()["outcome"], "passed")
        self.assertEqual(grade()["control_errno"], 1)
        self.assertIn("macOS also refuses", grade()["note"])
        self.assertEqual(grade(code=0)["outcome"], "passed")
        self.assertNotEqual(grade(calibrated=False)["outcome"], "passed")
        self.assertNotEqual(grade(control_stage="fork")["outcome"], "passed")
        self.assertNotEqual(grade(code=255)["outcome"], "passed")
        self.assertEqual(grade(stage="attach")["outcome"], "failed")

    def test_renderer_trace_proves_zero_grants_and_order(self):
        valid = ["landlock_restrict_self(...) = 0", "seccomp(...) = 0", "read(0, ...) = 1"]
        self.assertTrue(probe.startup(valid, True))
        self.assertFalse(probe.startup(valid[1:], True))
        self.assertFalse(probe.startup(["landlock_add_rule(...) = 0"] + valid, True))
        self.assertFalse(probe.startup(["read(0, ...) = -1"] + valid, True))
        self.assertFalse(probe.startup(["landlock_restrict_self(...) = -1"] + valid[1:], True))

    def test_failed_wait_is_not_a_fork_denial(self):
        for op in ("fork", "clone", "helper_attach"):
            result = probe.operation(op, record(errno.EPERM, stage="wait"), record(), op != "helper_attach")
            self.assertEqual(result["outcome"], "failed")


class FinishedTraceTests(unittest.TestCase):
    """strace -D writes detached, so a log without its exit line is no evidence."""

    def test_trace_complete_requires_the_final_strace_line(self):
        self.assertTrue(probe.trace_complete(["seccomp(...) = 0", "+++ exited with 3 +++"]))
        self.assertTrue(probe.trace_complete(["+++ killed by SIGKILL +++"]))
        self.assertFalse(probe.trace_complete(["seccomp(...) = 0", "read(0, ...) = 5"]))
        self.assertFalse(probe.trace_complete(["+++ exited with 3 +++", "read(0, ...)"]))
        self.assertFalse(probe.trace_complete([]))

    def test_finished_trace_waits_for_a_late_last_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "trace"
            path.write_text("seccomp(...) = 0\nread(0, ...) = 1\n")

            def arrive_late():
                time.sleep(0.05)
                with path.open("a") as stream:
                    stream.write("+++ exited with 3 +++\n")

            writer = threading.Thread(target=arrive_late)
            writer.start()
            start = time.monotonic()
            lines = probe.finished_trace(path)
            writer.join()
            self.assertGreaterEqual(time.monotonic() - start, 0.05)
            self.assertEqual(lines[-1], "+++ exited with 3 +++")
            self.assertTrue(probe.trace_complete(lines))

    def test_finished_trace_times_out_on_an_unfinished_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "trace"
            lines = ["seccomp(...) = 0", "read(0, ...) = 5"]
            path.write_text("\n".join(lines) + "\n")
            start = time.monotonic()
            got = probe.finished_trace(path, timeout=0.1)
            elapsed = time.monotonic() - start
        self.assertEqual(got, lines)
        self.assertFalse(probe.trace_complete(got))
        self.assertGreaterEqual(elapsed, 0.1)
        self.assertLess(elapsed, 1.0)

    def test_finished_trace_with_missing_file_returns_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(probe.finished_trace(Path(tmp) / "absent", timeout=0.05), [])

    def test_trace_cases_gate_on_a_complete_log(self):
        row = dict(fault="unconfined", sent=0, dispatched=0, gone=True, exit="code 3",
                   layers=0, abi=0, reply="0100")
        err = b"confine_failed:seccomp"
        injected = ["seccomp(SECCOMP_SET_MODE_FILTER) = -1 EPERM (INJECTED)"]

        def cases_for(lines):
            with mock.patch.object(probe.shutil, "which", return_value="strace"), \
                    mock.patch.object(probe, "trace", return_value=(row, err, lines)):
                return list(probe.trace_cases(object(), Path("."), "renderer"))

        graded = [c for c in cases_for(list(injected)) if c["id"] == "renderer_inject_seccomp"]
        self.assertEqual(graded[0]["outcome"], "failed")
        self.assertEqual(graded[0]["observed"], "unexpected startup")
        self.assertFalse(graded[0]["trace_complete"])
        startup_cut = [c for c in cases_for(list(injected)) if c["id"] == "renderer_startup"]
        self.assertEqual(startup_cut[0]["outcome"], "failed")
        self.assertFalse(startup_cut[0]["trace_complete"])

        graded = [c for c in cases_for(injected + ["+++ exited with 3 +++"]) if c["id"] == "renderer_inject_seccomp"]
        self.assertEqual(graded[0]["outcome"], "passed")
        self.assertEqual(graded[0]["observed"], "refused")
        self.assertTrue(graded[0]["trace_complete"])

    def test_trace_uses_its_own_process_group_argument(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(probe, "controller", return_value=([{"pid": 4}], mock.Mock(stderr=b""))), \
                    mock.patch.object(probe, "finished_trace", return_value=[]):
                probe.trace({"renderer": "/bin/echo"}, Path(tmp), "strace", "renderer")
            tokens = shlex.split((Path(tmp) / "launch").read_text())
        self.assertIn("-DD", tokens)
        self.assertNotIn("-D", tokens)

    @unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("strace"), "needs Linux strace")
    def test_group_kill_after_the_child_ends_leaves_a_complete_log(self):
        for _ in range(20):
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "trace"
                proc = subprocess.Popen(["strace", "-DD", "-o", str(path), "sh", "-c", "exit 3"],
                                        start_new_session=True)
                proc.wait()
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                lines = probe.finished_trace(path)
                self.assertTrue(probe.trace_complete(lines), lines)
