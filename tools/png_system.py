"""Bounded child runs and OS evidence for the headless PNG probe."""

import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import common

CLI_TIMEOUT_S = 10
TOOL_TIMEOUT_S = 30
BASE_ENV_KEYS = ("PATH", "HOME", "TMPDIR", "LANG")
LINUX_LIBS = {"linux-vdso.so.1", "libc.so.6", "ld-linux-x86-64.so.2"}
# The loader looks for these two files even for /usr/bin/true. Only these
# absolute paths are metadata, not the same names in another directory.
LOADER_FILES = {"/etc/ld.so.cache", "/etc/ld.so.preload"}
MAC_FRAMEWORKS = {"Foundation", "CoreFoundation", "Security"}
NETWORK_CONTROL = "import socket; socket.socket(socket.AF_INET, socket.SOCK_STREAM).close()"
DRI_CONTROL = """import os
fd = os.open('/dev', os.O_RDONLY)
try:
    os.close(os.open('dri', os.O_RDONLY, dir_fd=fd))
except OSError:
    pass
os.close(fd)
"""


def minimal_env(extra=None):
    """A minimal child env; DISPLAY and friends never pass through."""
    env = {key: os.environ[key] for key in BASE_ENV_KEYS if key in os.environ}
    env.setdefault("TMPDIR", tempfile.gettempdir())
    if extra:
        env.update(extra)
    return env


def run_once(argv, env, timeout=None):
    """Return exit, stdout, stderr, seconds and peak bytes from one fresh process.

    Temporary files avoid pipe deadlock. Poll wait4 every 0.1 ms to preserve
    macOS RSS and keep polling granularity well below 1 ms.
    """
    if timeout is None:
        timeout = CLI_TIMEOUT_S
    with tempfile.TemporaryFile() as out_f, tempfile.TemporaryFile() as err_f:
        start = time.monotonic()
        proc = subprocess.Popen(
            [str(a) for a in argv], cwd=common.ROOT, env=env, start_new_session=True,
            stdin=subprocess.DEVNULL, stdout=out_f, stderr=err_f,
        )
        try:
            while True:
                pid, status, usage = os.wait4(proc.pid, os.WNOHANG)
                if pid:
                    break
                if time.monotonic() - start >= timeout:
                    raise subprocess.TimeoutExpired(argv, timeout)
                time.sleep(0.0001)
        except BaseException:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            proc.wait()
            raise
        duration = time.monotonic() - start
        proc.returncode = os.waitstatus_to_exitcode(status)
        out_f.seek(0)
        err_f.seek(0)
        peak = usage.ru_maxrss * (1024 if common.os_key() == "linux" else 1)
        return proc.returncode, out_f.read(), err_f.read(), duration, peak


def record(cases, case_id, expected, observed, outcome, requirement="E00-REQ-10"):
    if outcome != "passed":
        print(f"png: {case_id}: {outcome}: {observed}", file=sys.stderr)
    cases.append({
        "id": case_id, "requirement": requirement, "expected": expected,
        "observed": observed, "outcome": outcome,
    })


def timeout_problem(exc):
    return {"kind": "timeout", "limit_s": exc.timeout}


def allowed_linux(line):
    """Check both the soname and its resolution, rejecting 'not found'."""
    names = re.sub(r"\s+\(0x[0-9a-fA-F]+\)$", "", line).split("=>")
    return len(names) <= 2 and all(Path(name.strip()).name in LINUX_LIBS for name in names)


def allowed_mac(line):
    path = Path(line.split(" (", 1)[0])
    if ".." in path.parts:
        return False
    if Path("/usr/lib") in path.parents:
        return True
    name = path.name
    root = Path("/System/Library/Frameworks") / f"{name}.framework"
    return name in MAC_FRAMEWORKS and root in path.parents


def window_backend_case(binary, cases):
    linux = common.os_key() == "linux"
    command = ["ldd"] if linux else ["otool", "-L"]
    allowed = allowed_linux if linux else allowed_mac
    expected = (
        "only the vDSO, libc and the loader" if linux
        else "only /usr/lib and Foundation, CoreFoundation or Security"
    )
    observed = {"tool": " ".join(command)}
    libs = []
    ok = False
    if not Path(binary).is_file():
        observed["error"] = "binary missing"
    else:
        try:
            code, out, _, _, _ = run_once([*command, binary], minimal_env(), TOOL_TIMEOUT_S)
            libs = [line.strip() for line in out.decode(errors="replace").splitlines() if line.strip()]
            if not linux and libs and libs[0] == f"{binary}:":
                libs.pop(0)
            hits = [line for line in libs if not allowed(line)]
            observed.update(exit=code, libs=libs, hits=hits)
            ok = code == 0 and bool(libs) and not hits
        except subprocess.TimeoutExpired as exc:
            observed.update(timeout_problem(exc))
        except OSError as exc:
            observed["error"] = exc.strerror
    record(cases, "window-backend-absent", expected, observed, "passed" if ok else "failed")
    return libs


def trace_syscalls(leader, argv, env):
    with tempfile.NamedTemporaryFile(suffix=".trace") as log:
        code, _, _, _, _ = run_once([*leader, "-o", log.name, *argv], env, TOOL_TIMEOUT_S)
        return code, log.read().decode(errors="replace").splitlines()


def is_network_line(line):
    """Count all syscalls and resumptions, excluding strace status markers."""
    return ("(" in line or "resumed>" in line) and "+++" not in line and "---" not in line


def network_case(binary, env, cases, check_png, libs):
    if common.os_key() != "linux":
        sandbox = "/usr/bin/sandbox-exec"
        expected = "works with the network denied, PNG matches reference.json, no CFNetwork/libnetwork"
        if not Path(sandbox).is_file():
            record(cases, "no-network", expected, "sandbox-exec not present", "untested")
            return
        try:
            code, out, _, _, _ = run_once(
                [sandbox, "-p", "(version 1)(allow default)(deny network*)", binary, "--probe-png", "-"], env
            )
        except subprocess.TimeoutExpired as exc:
            record(cases, "no-network", expected, timeout_problem(exc), "failed")
            return
        problems = check_png(out)
        hits = [line for line in libs if re.search("cfnetwork|libnetwork", line, re.I)]
        observed = {
            "method": "sandbox-exec", "exit": code, "decode_problems": problems,
            "network_libs": hits, "limitation": "an ignored attempt would not be seen",
        }
        ok = code == 0 and not problems and not hits
        record(cases, "no-network", expected, observed, "passed" if ok else "failed")
        return

    tracer = shutil.which("strace")
    for case_id, expected, argv, control in (
        ("no-network", "zero network syscalls", [binary, "--probe-png", "-"], False),
        ("network-trace-positive-control", "detect a socket", [sys.executable, "-c", NETWORK_CONTROL], True),
    ):
        if not tracer:
            record(cases, case_id, expected, "strace not installed", "untested")
            continue
        try:
            code, lines = trace_syscalls([tracer, "-f", "-e", "trace=network"], argv, env)
        except subprocess.TimeoutExpired as exc:
            record(cases, case_id, expected, timeout_problem(exc), "failed")
            continue
        calls = [line for line in lines if is_network_line(line)]
        ok = code == 0 and bool(lines) and bool(calls) == control
        observed = {"method": "strace", "exit": code, "network_syscalls": calls[:20], "log_lines": len(lines)}
        record(cases, case_id, expected, observed, "passed" if ok else "failed")


# Any traced call whose first argument, after an optional directory, is a path.
PATH_CALL = re.compile(
    r'\b\w+\((?:(?:AT_FDCWD|-?\d+)(?:<(?P<dir>[^>]+)>)?,\s*)?'
    r'"(?P<path>(?:[^"\\]|\\.)*)"'
)
CALL_RESULT = re.compile(r"\)\s+=\s+(\d+)(?:<([^>]+)>)?")


def normalized_path(path):
    # Linux treats two leading slashes like one, unlike posixpath.normpath.
    return os.path.normpath("/" + path.lstrip("/"))


def traced_paths(lines):
    """Yield requested and kernel-resolved paths, including failed attempts."""
    pending = {}
    for line in lines:
        # strace -f can split a call across two lines when a child runs.
        prefix, _, call = line.strip().partition(" ")
        if prefix.isdigit():
            if call.endswith("<unfinished ...>"):
                pending[prefix] = call.removesuffix("<unfinished ...>")
                continue
            if call.lstrip().startswith("<... ") and " resumed>" in call:
                line = pending.pop(prefix, "") + call.split(" resumed>", 1)[1]
        match = PATH_CALL.search(line)
        result = CALL_RESULT.search(line)
        if match:
            yield normalized_path(os.path.join(match["dir"] or str(common.ROOT), match["path"]))
        if result and result[2]:
            yield normalized_path(result[2])


def file_hits(lines):
    dri, libraries = set(), set()
    # strace names no directory for some calls, so a path after this could be misread.
    dri.update("changed directory" for line in lines if re.search(r"\bf?chdir\(", line))
    for path in traced_paths(lines):
        if path == "/dev/dri" or path.startswith("/dev/dri/"):
            dri.add(path)
        name = Path(path).name
        if ".so" in name and name not in LINUX_LIBS and path not in LOADER_FILES:
            libraries.add(path)
    return sorted(dri), sorted(libraries)


DYLD_LINE = re.compile(r"^dyld\[\d+\]: (?:<[^>]*> )?(/.*)$")


WINDOW_LIBS = ("AppKit", "CoreGraphics", "HIToolbox", "Metal", "OpenGL", "QuartzCore", "SkyLight")


def dyld_images(argv, env):
    """Every image dyld loads for a run, including later dlopen calls."""
    code, _, err, _, _ = run_once(argv, {**env, "DYLD_PRINT_LIBRARIES": "1"})
    own = os.path.realpath(argv[0])
    images = set()
    for line in err.decode(errors="replace").splitlines():
        match = DYLD_LINE.match(line)
        if match and os.path.realpath(match[1]) != own:
            images.add(match[1])
        elif not match and line.startswith("dyld["):
            # Kept whole, so an unknown form is an extra image and not a blind spot.
            images.add(re.sub(r"^dyld\[\d+\]: ", "", line))
    return code, images


def mac_runtime_case(binary, env, cases):
    """Compare with an empty C program: macOS itself can load hundreds of frameworks into
    any process, which a fixed allowlist would blame on the CLI."""
    expected = "dyld loads nothing for the CLI that it does not load for an empty C program"
    compiler = shutil.which("cc")
    if not compiler:
        record(cases, "runtime-libraries", expected, "cc not installed, so no empty program", "untested")
        return
    with tempfile.TemporaryDirectory() as tmp:
        source, empty = Path(tmp) / "empty.c", Path(tmp) / "empty"
        source.write_text("int main(void) { return 0; }\n")
        try:
            built, *_ = run_once([compiler, source, "-o", empty], minimal_env(), TOOL_TIMEOUT_S)
            if built or not empty.is_file():
                record(cases, "runtime-libraries", expected, {"empty_program_build_exit": built}, "failed")
                return
            empty_code, baseline = dyld_images([empty], env)
            code, images = dyld_images([binary, "--probe-png", "-"], env)
        except subprocess.TimeoutExpired as exc:
            record(cases, "runtime-libraries", expected, timeout_problem(exc), "failed")
            return
    hits = sorted(path for path in images - baseline if not allowed_mac(path))
    observed = {
        "method": "DYLD_PRINT_LIBRARIES", "exit": [empty_code, code],
        "loaded": {"empty_program": len(baseline), "cli": len(images)}, "hits": hits[:20],
        "window_libs_in_any_process": sorted({Path(path).name for path in baseline} & set(WINDOW_LIBS)),
        "limitation": "a failed load, or a load of a library the empty program also has, would not be seen",
    }
    ok = code == empty_code == 0 and baseline and images and not hits
    record(cases, "runtime-libraries", expected, observed, "passed" if ok else "failed")


def dri_case(binary, env, cases):
    expected = "no file call names a path under /dev/dri"
    if common.os_key() != "linux":
        record(cases, "no-dri-open", expected, "macOS has no /dev/dri", "not_applicable")
        mac_runtime_case(binary, env, cases)
        return
    tracer = shutil.which("strace")
    checks = (
        ("no-dri-open", expected),
        ("runtime-libraries", "no file call names another shared object, found or not"),
    )
    control = ("dri-trace-positive-control", "detect an open of dri relative to /dev")
    if not tracer:
        for case_id, expectation in (*checks, control):
            record(cases, case_id, expectation, "strace not installed", "untested")
        return

    leader = [tracer, "-f", "-y", "-e", "trace=%file,fchdir", "-s", "4096"]
    try:
        code, lines = trace_syscalls(leader, [binary, "--probe-png", "-"], env)
        dri, libraries = file_hits(lines)
        for (case_id, expectation), hits in zip(checks, (dri, libraries)):
            ok = code == 0 and bool(lines) and not hits
            observed = {"method": "strace", "exit": code, "hits": hits, "log_lines": len(lines)}
            record(cases, case_id, expectation, observed, "passed" if ok else "failed")
    except subprocess.TimeoutExpired as exc:
        for case_id, expectation in checks:
            record(cases, case_id, expectation, timeout_problem(exc), "failed")

    try:
        code, lines = trace_syscalls(leader, [sys.executable, "-c", DRI_CONTROL], env)
        dri, _ = file_hits(lines)
        ok = code == 0 and "/dev/dri" in dri
        record(cases, *control, {"exit": code, "hits": dri}, "passed" if ok else "failed")
    except subprocess.TimeoutExpired as exc:
        record(cases, *control, timeout_problem(exc), "failed")


WRITE_FAILURE = "exit 1, empty stdout, exact headless: write_failed diagnostic, unchanged directory and old file"


def listing(root):
    entries = {}
    for path in root.rglob("*"):
        info = path.lstat()
        entries[path.relative_to(root)] = (stat.S_IFMT(info.st_mode), info.st_size)
    return entries


def check_unwritable(binary, cases, case_id, root, target, old=False):
    before = listing(root)
    problems = []
    try:
        code, out, err, _, _ = run_once([binary, "--probe-png", target], minimal_env())
        if code != 1:
            problems.append({"kind": "exit", "observed": code})
        if out:
            problems.append({"kind": "stdout", "bytes": len(out)})
        if err != b"headless: write_failed\n":
            problems.append({"kind": "stderr", "observed": "wrong or missing diagnostic"})
    except subprocess.TimeoutExpired as exc:
        problems.append(timeout_problem(exc))
    if listing(root) != before:
        problems.append({"kind": "directory", "observed": "recursive listing changed"})
    if old and (not target.is_file() or target.read_bytes() != b"OLD"):
        problems.append({"kind": "target", "observed": "old file changed or missing"})
    record(cases, case_id, WRITE_FAILURE, problems or "all conditions met",
           "failed" if problems else "passed", "E00-REQ-11")


def unwritable_cases(binary, cases):
    """Use isolated trees so a leftover in one case cannot mask another."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        check_unwritable(binary, cases, "unwritable-missing-parent", root, root / "missing" / "out.png")

    case_id = "unwritable-read-only-dir"
    if os.geteuid() == 0:
        record(cases, case_id, WRITE_FAILURE, "root ignores directory permissions", "untested", "E00-REQ-11")
    else:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ro = root / "readonly"
            ro.mkdir()
            old = ro / "target.png"
            old.write_bytes(b"OLD")
            ro.chmod(0o500)
            try:
                check_unwritable(binary, cases, case_id, root, old, old=True)
            finally:
                ro.chmod(0o700)

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        target = root / "dirtarget"
        target.mkdir()
        check_unwritable(binary, cases, "unwritable-target-is-directory", root, target)
