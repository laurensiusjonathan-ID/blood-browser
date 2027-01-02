"""Independent checks of the S7 grader. No OS or compiler dependencies."""

import errno
import sys
import unittest
from pathlib import Path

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
