"""Exercise harness failure paths with short-lived stand-ins in separate groups."""

import json
import signal
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import ipc_probe as probe  # noqa: E402


class Cleanup(unittest.TestCase):
    def test_stop_ends_child_in_own_group(self):
        controller = """
import json, subprocess, time
child = subprocess.Popen(['/bin/sleep', '3'], start_new_session=True,
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
print(json.dumps(dict(event='child', case='hang', pid=child.pid)), flush=True)
time.sleep(5)
"""
        run = probe.Probe([sys.executable, "-c", controller], {}, (), subprocess.DEVNULL)
        try:
            pid = run.next()["pid"]
        finally:
            run.stop()
        self.assertTrue(probe.wait_dead(pid, 0.5), "hostile child survived stop()")

    def direct(self, script):
        # The stand-in exits on its own even if the harness has no deadline.
        spawn = subprocess.Popen

        def start(argv, **kwargs):
            if argv[0] != "renderer":
                return spawn(argv, **kwargs)
            self.renderer = spawn([sys.executable, "-c", script], **kwargs)
            self.addCleanup(self.renderer.__exit__, None, None, None)
            self.addCleanup(self.renderer.kill)
            return self.renderer

        with patch.object(probe.subprocess, "Popen", start), open(probe.REFERENCE) as source:
            probe.renderer_cases("renderer", json.load(source), "synthetic", source.fileno())

    def test_silent_renderer_times_out_and_is_reaped(self):
        with patch.object(probe, "RENDERER_TIMEOUT_S", 0.1):
            with self.assertRaises(TimeoutError):
                self.direct("import time; time.sleep(1)")
        self.assertEqual(self.renderer.returncode, -signal.SIGKILL)

    def test_inspection_error_reaps_renderer(self):
        with patch.object(probe, "descriptors", side_effect=OSError("inspection failed")):
            with self.assertRaisesRegex(OSError, "inspection failed"):
                self.direct("import os,time; os.write(1, bytes(52)); time.sleep(3)")
        self.assertEqual(self.renderer.returncode, -signal.SIGKILL)

    @unittest.skipUnless(sys.platform == "linux", "Linux /proc and prlimit")
    def test_dead_renderer_without_vmpeak_leaves_a_failed_case(self):
        import time
        from contextlib import contextmanager

        @contextmanager
        def start(parent):
            # EOF after a request, with the process still waiting to be reaped.
            script = "import os; os.write(1, b'ready'); os.read(0, 52); os._exit(3)"
            with subprocess.Popen([sys.executable, "-c", script], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0) as child:
                yield child, time.monotonic() + 5

        with patch.object(Path, "read_text", return_value="State:\tZ\n"):
            case = probe.maximum_render(start, b"ready", (1, 2, 3))
        self.assertEqual(case["outcome"], "failed")
        self.assertEqual(case["observed"], 0)
        self.assertIsNone(case["peak_virtual_kib"])
        self.assertIn("VmPeak unavailable during maximum render", case["problems"])
