"""Synthetic CLI failures and OS tool output for E00-S5."""

import contextlib
import io
import os
import shlex
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import common
import png_probe as probe

system = sys.modules[probe.dri_case.__module__]
WRITE_ERROR = "echo 'headless: write_failed' >&2\nexit 1"
LIBS = """linux-vdso.so.1 (0x123)
libc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x456)
/lib64/ld-linux-x86-64.so.2 (0x789)"""
DRI = '123 openat(3</dev>, "dri", O_RDONLY) = -1 ENOENT'
CLEAN = '123 openat(AT_FDCWD, "/lib/libc.so.6", O_RDONLY) = 3</lib/libc.so.6>'


class SystemTest(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        stack.enter_context(mock.patch.dict(os.environ, PATH=str(self.root)))
        stack.enter_context(mock.patch.object(common, "os_key", return_value="linux"))
        self.binary = self.script("fake", "exit 0")

    def script(self, name, body):
        path = self.root / name
        path.write_text("#!/bin/sh\n" + body + "\n")
        path.chmod(0o755)
        return path

    def unwritable(self, body, uid=1000):
        cases = []
        with mock.patch("os.geteuid", return_value=uid):
            probe.unwritable_cases(self.script("fake", body), cases)
        self.assertEqual(len(cases), 3)
        return {c["id"]: c["outcome"] for c in cases}

    def test_silent_signal_and_wrong_diagnostics_fail(self):
        for body in ("exit 1", "kill -TERM $$", "echo wrong >&2\nexit 1",
                     "echo extra >&2\n" + WRITE_ERROR, "echo stray\n" + WRITE_ERROR,
                     "echo 'headless: write_failed' >&2\nexit 2"):
            with self.subTest(body=body):
                self.assertEqual(set(self.unwritable(body).values()), {"failed"})

    def test_recursive_leftovers_and_same_size_overwrite_fail(self):
        body = """
case "$2" in
    */out.png) p=${2%/*}; : > "${p%/*}/left.tmp" ;;
    */target.png) printf NEW > "$2" ;;
    */dirtarget) : > "$2/left.tmp" ;;
esac
"""
        self.assertEqual(set(self.unwritable(body + WRITE_ERROR).values()), {"failed"})

    def test_exact_diagnostic_and_root(self):
        self.assertEqual(set(self.unwritable(WRITE_ERROR).values()), {"passed"})
        self.assertEqual(self.unwritable(WRITE_ERROR, uid=0)["unwritable-read-only-dir"], "untested")

    def libraries(self, lines, code=0, mac=False, binary=None):
        tool = "otool" if mac else "ldd"
        prefix = 'test "$1" = "-L" || exit 2\necho "$2:"\n' if mac else ""
        self.script(tool, prefix + f"echo {shlex.quote(lines)}\nexit {code}")
        cases = []
        with mock.patch.object(common, "os_key", return_value="macos" if mac else "linux"):
            probe.window_backend_case(binary or self.binary, cases)
        return cases[0]

    def test_linux_allowlist_checks_both_names(self):
        self.assertEqual(self.libraries(LIBS)["outcome"], "passed")
        for line in ["libEGL.so.1", "/etc/ld.so.cache", "libc.so.60", "evil-libc.so.6", "libc.so.6 => not found",
                     "libc.so.6 => /tmp/libGL.so.1", "libdrm.so.2 => /lib/libc.so.6"]:
            with self.subTest(line=line):
                case = self.libraries(LIBS + "\n" + line)
                self.assertEqual(case["outcome"], "failed")
                self.assertIn(line, str(case["observed"]))

    def test_empty_failed_or_missing_library_evidence(self):
        for mac in [False, True]:
            with self.subTest(mac=mac):
                good = "/usr/lib/libSystem.B.dylib" if mac else LIBS
                self.assertEqual(self.libraries("", mac=mac)["outcome"], "failed")
                self.assertEqual(self.libraries(good, 1, mac)["outcome"], "failed")
                self.assertEqual(self.libraries(good, 0, mac, self.root / "absent")["outcome"], "failed")

    def test_macos_uses_otool_L_and_names_unknown_libraries(self):
        allowed = ["/usr/lib/libSystem.B.dylib (compatibility version 1.0.0)"]
        for name in ("Foundation", "CoreFoundation", "Security"):
            allowed.append(f"/System/Library/Frameworks/{name}.framework/Versions/A/{name}")
        self.assertEqual(self.libraries("\n".join(allowed), mac=True)["outcome"], "passed")
        for bad in ["/usr/local/lib/libextra.dylib", "/System/Library/Frameworks/Metal.framework/Metal",
                    "/tmp/Foundation.framework/Foundation", "/usr/lib/../libextra.dylib"]:
            with self.subTest(bad=bad):
                case = self.libraries(bad, mac=True)
                self.assertEqual(case["outcome"], "failed")
                self.assertIn(bad, str(case["observed"]))

    def test_missing_tracer_and_macos_dri(self):
        self.script("ldd", "echo libc.so.6")
        cases = []
        probe.dri_case(self.binary, {}, cases)
        self.assertEqual(cases[0]["outcome"], "untested")
        cases.clear()
        with mock.patch.object(common, "os_key", return_value="macos"):
            probe.dri_case(self.binary, {}, cases)
        self.assertEqual(cases[0]["outcome"], "not_applicable")
        self.assertIn("macOS", cases[0]["observed"])

    def mac_runtime(self, baseline, lines, compiler=True):
        # Real programs cannot stand in here: on a Mac, dyld adds its own lines to them.
        def run(argv, env, *_):
            if argv[0] == "/fake/cc":
                Path(argv[-1]).write_bytes(b"")
                return 0, b"", b"", 0, 0
            self.assertEqual(env["DYLD_PRINT_LIBRARIES"], "1")
            images = lines if argv[0] == self.binary else baseline
            text = "\n".join([f"dyld[7]: <EF-56> {argv[0]}", "other output", *images])
            return 0, b"", text.encode(), 0, 0

        cases = []
        with mock.patch.object(common, "os_key", return_value="macos"), \
                mock.patch("shutil.which", return_value="/fake/cc" if compiler else None), \
                mock.patch.object(system, "run_once", side_effect=run):
            probe.dri_case(self.binary, {}, cases)
        self.assertEqual(cases[1]["id"], "runtime-libraries")
        return cases[1]

    def test_macos_runtime_libraries_are_compared_with_an_empty_program(self):
        frameworks = "/System/Library/Frameworks"
        system_lib = "dyld[7]: <AB-12> /usr/lib/libSystem.B.dylib"
        graphics = f"dyld[7]: <AB-13> {frameworks}/CoreGraphics.framework/Versions/A/CoreGraphics"
        appkit = f"dyld[7]: <CD-34> {frameworks}/AppKit.framework/Versions/C/AppKit"
        for baseline, lines, outcome in [
            ([system_lib], [system_lib], "passed"),
            ([system_lib, graphics], [system_lib, graphics], "passed"),
            ([system_lib, graphics], [system_lib, graphics, appkit], "failed"),
            ([system_lib], [system_lib, "dyld[7]: move <CD-34> @rpath/AppKit"], "failed"),
            ([system_lib], [system_lib, "dyld[7]: <CD-35> /usr/lib/libextra.dylib"], "failed"),
            ([system_lib], [], "failed"),
            ([], [system_lib], "failed"),
        ]:
            with self.subTest(baseline=baseline, lines=lines):
                self.assertEqual(self.mac_runtime(baseline, lines)["outcome"], outcome)
        case = self.mac_runtime([system_lib, graphics], [system_lib, graphics, appkit])
        self.assertIn("AppKit", str(case["observed"]["hits"]))
        self.assertEqual(case["observed"]["window_libs_in_any_process"], ["CoreGraphics"])
        self.assertEqual(self.mac_runtime([system_lib], [system_lib], compiler=False)["outcome"], "untested")

    def trace(self, lines, control=DRI):
        cases = []
        with mock.patch("shutil.which", return_value="strace"), \
                mock.patch.object(system, "trace_syscalls", side_effect=[(0, lines), (0, [control])]) as trace:
            probe.dri_case(self.binary, {}, cases)
        return {c["id"]: c for c in cases}, trace

    def test_failed_and_resolved_dri_opens(self):
        for line in [DRI, 'open("/dev/dri", O_RDONLY) = -1 ENOENT',
                     'open("//dev/./dri/card0", O_RDONLY) = -1 ENOENT',
                     'openat2(4</dev>, "./dri/card0", {flags=O_RDONLY}, 24) = -1 EACCES',
                     'openat(AT_FDCWD</dev/dri>, "card1", O_RDWR) = -1 EPERM',
                     'stat("/dev/dri/card0", 0x7ffd) = -1 ENOENT',
                     'newfstatat(AT_FDCWD</tmp>, "/dev/dri/card0", 0x7ffd, 0) = -1 ENOENT',
                     'chdir("/dev") = 0', '7 fchdir(3</dev>) = 0',
                     'openat(AT_FDCWD, "/tmp/link", O_RDONLY) = 3</dev/dri/renderD128>']:
            with self.subTest(line=line):
                cases, _ = self.trace([line])
                self.assertEqual(cases["no-dri-open"]["outcome"], "failed")

    def test_runtime_libraries_use_the_same_trace(self):
        for lines in [
            ['open("/tmp/libGL.so.1", O_RDONLY) = 5'],
            ['open("/tmp/ld.so.cache", O_RDONLY) = 5'],
            ['open("/tmp/link", O_RDONLY) = 4</lib/libvulkan.so.1>'],
            ['openat(3</lib>, "libc.so.6.bak", O_RDONLY) = 3'],
            ['open("/lib/libGL.so", O_RDONLY) = -1 ENOENT'],
            ['openat(AT_FDCWD, "libwayland-absent.so.0", O_RDONLY) = -1 ENOENT'],
            ['access("/lib/libvulkan.so.1", F_OK) = -1 ENOENT'],
            ['123 openat(3</lib>, "libEGL.so", O_RDONLY <unfinished ...>', '123 <... openat resumed>) = 3'],
        ]:
            with self.subTest(lines=lines):
                cases, _ = self.trace(lines)
                self.assertIn("runtime-libraries", cases)
                self.assertEqual(cases["runtime-libraries"]["outcome"], "failed")
        cases, trace = self.trace([CLEAN, 'open("/etc/ld.so.cache", O_RDONLY) = 3</etc/ld.so.cache>',
                                   'access("/etc/ld.so.preload", R_OK) = -1 ENOENT',
                                   'open("/dev/driver", O_RDONLY) = -1 ENOENT'])
        self.assertEqual({c["outcome"] for c in cases.values()}, {"passed"})
        self.assertEqual(trace.call_count, 2)
        run, control = trace.call_args_list
        self.assertEqual(run.args[0], control.args[0])
        self.assertEqual(run.args[0][:5], ["strace", "-f", "-y", "-e", "trace=%file,fchdir"])
        self.assertIn("dir_fd", control.args[1][-1])

    def test_broken_positive_control_fails(self):
        cases, _ = self.trace([CLEAN], control=CLEAN)
        self.assertIn("dri-trace-positive-control", cases)
        self.assertEqual(cases["dri-trace-positive-control"]["outcome"], "failed")

    def test_hanging_trace_still_runs_positive_control(self):
        self.script("strace", """
while [ "$1" != "-o" ]; do shift; done
case "$3" in
    */fake) /bin/sleep 1 ;;
    *) echo 'openat(3</dev>, "dri", O_RDONLY) = -1 ENOENT' > "$2" ;;
esac
""")
        cases = []
        with mock.patch.object(system, "TOOL_TIMEOUT_S", 0.1, create=True):
            probe.dri_case(self.binary, probe.minimal_env(), cases)
        self.assertEqual(cases[0]["outcome"], "failed")
        self.assertIn("timeout", str(cases[0]["observed"]))
        self.assertEqual(cases[-1]["id"], "dri-trace-positive-control")
        self.assertEqual(cases[-1]["outcome"], "passed")

    def test_hanging_library_tool_fails(self):
        self.script("ldd", "/bin/sleep 1\necho 'libc.so.6'")
        cases = []
        with mock.patch.object(system, "TOOL_TIMEOUT_S", 0.1, create=True):
            probe.window_backend_case(self.binary, cases)
        self.assertEqual(cases[0]["outcome"], "failed")
        self.assertEqual(cases[0]["observed"]["kind"], "timeout")

    def test_timeout_kills_group_reaps_child_and_continues(self):
        pid_file = self.root / "pids"
        binary = self.script("fake", f'/bin/sleep 2 & echo "$$ $!" > {shlex.quote(str(pid_file))}\nwait')
        cases = []
        with mock.patch.object(system, "CLI_TIMEOUT_S", 0.15, create=True):
            probe.timed_case(binary, probe.minimal_env(), (), probe.REFERENCE, 1, "hung", cases)
        self.assertIn("timeout", str(cases[0]["observed"]))
        self.assertEqual(cases[0]["outcome"], "failed")
        pid, grandchild = map(int, pid_file.read_text().split())
        with self.assertRaises(ChildProcessError):
            os.waitpid(pid, os.WNOHANG)
        for _ in range(30):
            result = subprocess.run(["/bin/ps", "-o", "stat=", "-p", str(grandchild)],
                                    capture_output=True, text=True, timeout=2)
            if not result.stdout.strip() or result.stdout.strip().startswith("Z"):
                break
            time.sleep(0.02)
        else:
            self.fail("grandchild still running")
        self.assertEqual(probe.run_once(["/bin/sh", "-c", "exit 0"], {})[0], 0)


if __name__ == "__main__":
    unittest.main()
