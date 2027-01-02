"""Controller/child IPC probe (E00-S6, E00-REQ-14..18).

`ipc_probe.py [--out FILE]` builds the renderer, the hostile test child and the
probe program, runs the probe with a synthetic secret in its environment and an
extra inheritable descriptor open, and judges every case from outside.

The probe prints what the controller decided and stops after each line so this
harness can look at the processes itself: environment, descriptors, parentage,
survivors. The expected decisions, and the renderer's bytes and pixels, are
written here without using any Blood code.

Synthetic data only. See sandbox_probe.py for the independent isolation checks.

Exit codes: 0 passed, 1 failed, 3 untested. A case that the OS makes impossible is
not_applicable, with the reason in `observed`; it does not count against the outcome.
"""

import argparse
import json
import os
import queue
import secrets
import select
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager, suppress
from pathlib import Path

import common
from ipc_checks import (
    HEADER,
    KIND_READY,
    KIND_REPLY,
    KIND_REQUEST,
    LINUX_ONLY,
    OP_PING,
    OP_RENDER,
    bad_log_lines,
    case_decision,
    expected_cases,
    expected_pixels,
    frame_desc,
    judge,
    leaked,
    message,
    operations,
    parse_environ,
    parse_lsof_fds,
    parse_proc_stat,
    parse_ps,
    survivors,
    within_deadline,
)

BIN_DIR = common.ROOT / "out" / "bin"
REFERENCE = common.ROOT / "tests" / "fixtures" / "pattern" / "reference.json"
PROGRAMS = (
    ("renderer", "browser.renderer.main", "ipc-renderer"),
    ("testchild", "testchild.ipc.main", "ipc-testchild"),
    ("probe", "browser.controller.probe.main", "ipc-probe"),
)
LINE_TIMEOUT_S = 60
RENDERER_TIMEOUT_S = 20


# ---- looking at processes --------------------------------------------------


def process_table():
    if common.os_key() == "linux":
        table = []
        for entry in os.listdir("/proc"):
            if entry.isdigit():
                try:
                    table.append(parse_proc_stat(Path(f"/proc/{entry}/stat").read_text()))
                except (OSError, ValueError):
                    pass
        return table
    done = subprocess.run(
        ["ps", "-A", "-o", "pid=,ppid=,pgid=,stat="], capture_output=True, timeout=30, check=True
    )
    return parse_ps(done.stdout.decode("ascii", "replace"))


def descriptors(pid, timeout=60):
    if common.os_key() == "linux":
        return sorted(int(name) for name in os.listdir(f"/proc/{pid}/fd"))
    done = subprocess.run(
        ["lsof", "-a", "-p", str(pid), "-d", "0-65535", "-F", "f"], capture_output=True, timeout=timeout
    )
    return parse_lsof_fds(done.stdout.decode("ascii", "replace"))


def process_state(pid):
    for row in process_table():
        if row[0] == pid:
            return row[3]
    return None


def wait_dead(pid, seconds):
    """True once the process is gone or only a zombie awaiting its new parent."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if process_state(pid) in (None, "Z"):
            return True
        time.sleep(0.02)
    return False


def leftovers(controller, child_pids, hidden):
    """Survivors of a job. A killed grandchild gets a moment to be torn down by the
    kernel; a child of the controller gets none, since it must already be reaped."""
    end = time.monotonic() + 1
    while True:
        table = process_table()
        left = [p for p in survivors(table, controller, child_pids) if p not in hidden]
        direct = any(row[1] == controller for row in table if row[0] in left)
        if not left or direct or time.monotonic() >= end:
            return left
        time.sleep(0.02)


def grandchild_problems(replies):
    """The grandchild case replies with the pid it left in the child's group."""
    try:
        pid = int(bytes.fromhex(replies[0]).decode("ascii"))
    except (IndexError, ValueError):
        return ["the child did not report a grandchild"]
    if pid <= 1 or not wait_dead(pid, 1):
        return ["the grandchild outlived its channel"]
    return []


def mac_environment_text(pid):
    done = subprocess.run(
        ["ps", "-E", "-ww", "-p", str(pid), "-o", "command="], capture_output=True, timeout=30
    )
    return done.stdout.decode("utf-8", "replace")


class Probe:
    """The probe program, driven one line at a time."""

    def __init__(self, argv, env, pass_fds, stderr):
        self.process = subprocess.Popen(
            [str(a) for a in argv],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=stderr,
            env=env,
            pass_fds=pass_fds,
            start_new_session=True,
        )
        self.raw = bytearray()
        self.lines = queue.Queue()
        self.last = "start"
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        for line in self.process.stdout:
            self.raw += line
            self.lines.put(line)
        self.lines.put(None)

    def next(self):
        try:
            line = self.lines.get(timeout=LINE_TIMEOUT_S)
        except queue.Empty:
            raise RuntimeError(f"the controller is stuck: no line for {LINE_TIMEOUT_S} s after {self.last}") from None
        if line is None:
            raise RuntimeError(f"probe ended early after {self.last}")
        parsed = json.loads(line)
        self.last = f"{parsed['event']} {parsed['case']}"
        return parsed

    def go(self):
        self.process.stdin.write(b"go\n")
        self.process.stdin.flush()

    def _stop_children(self):
        # Wait for an actual stop before checking parentage. The controller
        # cannot reap (and release a pid) between the snapshot and the kills.
        controller = self.process.pid
        self.process.send_signal(signal.SIGSTOP)
        end = time.monotonic() + 2
        while True:
            pid, status = os.waitpid(controller, os.WUNTRACED | os.WNOHANG)
            if pid:
                if not os.WIFSTOPPED(status):
                    self.process.returncode = os.waitstatus_to_exitcode(status)
                    return
                break
            if time.monotonic() >= end:
                raise RuntimeError("controller did not stop for child cleanup")
            time.sleep(0.01)
        # Include children still starting up, before their first announcement.
        for pid, parent, _, _ in process_table():
            if parent == controller:
                # macOS refuses a group that holds only zombies with EPERM.
                with suppress(ProcessLookupError, PermissionError):
                    os.killpg(pid, signal.SIGKILL)  # helpers in the original group
                with suppress(ProcessLookupError, PermissionError):
                    os.kill(pid, signal.SIGKILL)  # even if it moved groups

    def stop(self):
        try:
            if self.process.poll() is None:
                with suppress(ChildProcessError, ProcessLookupError):
                    self._stop_children()
        finally:
            self.process.kill()
            self.process.wait()
            self.reader.join(timeout=10)
            self.process.stdin.close()
            self.process.stdout.close()


# ---- the run ---------------------------------------------------------------


def build(compiler):
    binaries = {}
    for name, entry, output in PROGRAMS:
        binary = BIN_DIR / output
        result = common.run_child([compiler, "build", entry, "-o", binary], cwd=common.ROOT)
        if result.returncode != 0:
            sys.stderr.write(result.stdout.decode("utf-8", "replace"))
            sys.stderr.write(result.stderr.decode("utf-8", "replace"))
            print(f"ipc: build failed for {name}", file=sys.stderr)
            return None
        binaries[name] = binary
    return binaries


def inspect_child(pid, controller, allowlist, marker, mac_env_visible, escaped=False):
    """Independent view of a live child: parentage, descriptors, environment."""
    problems, untested = [], []
    row = next((r for r in process_table() if r[0] == pid), None)
    if row is None:
        return [f"child {pid} is not running"], untested
    if row[1] != controller:
        problems.append("the child is not the controller's child")
    if row[2] != (controller if escaped else pid):
        problems.append("the child is in the wrong process group")
    held = descriptors(pid)
    if held != [0, 1, 2]:
        problems.append(f"the child holds descriptors {held}")
    if common.os_key() == "linux":
        environ = Path(f"/proc/{pid}/environ").read_bytes()
        if parse_environ(environ) != sorted(allowlist):
            problems.append("the child's environment is not the allowlist")
        if leaked(marker, {"environ": environ}):
            problems.append("the secret marker is in the child's environment")
    else:
        text = mac_environment_text(pid)
        if marker in text:
            problems.append("the secret marker is in the child's environment")
        if not mac_env_visible:
            untested.append("ps -E does not show environments here")
    return problems, untested


def run_cases(binaries, data_dir, expected, marker, extra_fd, stderr):
    """Drive the probe through every case. Returns (report cases, probe stdout)."""
    env = common.child_env({"SYNTHETIC_SECRET": marker})
    probe = Probe(
        [binaries["probe"], "run", binaries["renderer"], binaries["testchild"], data_dir],
        env,
        (extra_fd,),
        stderr,
    )
    reports = []
    seen = []
    hidden = set()
    try:
        pid = probe.process.pid
        mac_env_visible = common.os_key() == "macos" and marker in mac_environment_text(pid)
        while True:
            line = probe.next()
            if line["event"] == "done":
                break
            if line["event"] != "job_start":
                raise RuntimeError(f"unexpected {line['event']} before job_start")
            name = line["case"]
            want = expected.get(name)
            if want is None:
                raise RuntimeError(f"unknown case {name}")
            seen.append(name)
            before = descriptors(pid)
            problems, untested = [], []
            if extra_fd not in before:
                problems.append("calibration: the controller lacks the extra descriptor")
            if common.os_key() == "linux" and not leaked(
                marker, {"environ": Path(f"/proc/{pid}/environ").read_bytes()}
            ):
                problems.append("calibration: the controller lacks the secret marker")
            own_count = line["fds"]
            children = set()
            started = time.monotonic()
            probe.go()
            while True:
                line = probe.next()
                if line["event"] == "child":
                    children.add(line["pid"])
                    found, skipped = inspect_child(
                        line["pid"], pid, want.get("env", []), marker, mac_env_visible,
                        name in ("escape_hang", "escape_close", "stopped_hang"),
                    )
                    problems += found
                    untested += skipped
                    started = time.monotonic()
                    probe.go()
                elif line["event"] == "kill_child":
                    if line["pid"] not in children:
                        raise RuntimeError("asked to kill a process that is not a child")
                    os.kill(line["pid"], signal.SIGKILL)
                    if not wait_dead(line["pid"], 5):
                        problems.append("the killed child did not die")
                    probe.go()
                elif line["event"] == "job_end":
                    break
                else:
                    raise RuntimeError(f"unexpected event {line['event']}")
            wall_ms = int((time.monotonic() - started) * 1000)

            problems += judge(want, line)
            if len(children) != want.get("children", 1):
                problems.append(f"started {len(children)} children")
            if want.get("grandchild"):
                problems += grandchild_problems(line["replies"])
            if want.get("hidden"):
                # Dead, though only its tracer can tell. Alive would be a failure.
                if any(process_state(child) != "Z" for child in children):
                    problems.append("the traced child is not dead")
                hidden |= children
            left = leftovers(pid, children, hidden)
            if left:
                problems.append(f"survivors after the job: {left}")
            after = descriptors(pid)
            if after != before:
                problems.append(f"controller descriptors went from {before} to {after}")
            if line["fds"] != own_count:
                problems.append("the controller's own descriptor count changed")
            # Keep the original last-step summary for existing report readers.
            last = line["timings"][-1] if line["timings"] else {}
            deadline = want.get("bound_ms", last.get("deadline_ms"))
            if (not want["alive"] or "bound_ms" in want) and deadline and name != "expired":
                if not within_deadline(wall_ms, deadline):
                    problems.append(f"ended after {wall_ms} ms, deadline {deadline} ms")
            probe.go()

            codes = [f"{d['by']}:{d['op']}:{d['reason']}" for d in line["decisions"]]
            reports.append(
                {
                    "id": name,
                    "requirement": want["requirement"],
                    "expected": case_decision(want["ops"]),
                    "observed": case_decision(codes),
                    "outcome": "failed" if problems else "passed",
                    "privileged_effects": line["effects"],
                    "operations": operations(line["decisions"]),
                    "problems": problems,
                    "not_checked": untested,
                    "timings": line["timings"],
                    **last,
                    "controller_fds": [len(before), len(after)],
                }
            )
        if probe.process.wait(timeout=30) != 0:
            raise RuntimeError(f"probe exited with {probe.process.returncode}")
    finally:
        probe.stop()
    missing = [name for name in expected if name not in seen]
    if missing:
        raise RuntimeError(f"cases not run: {missing}")
    return reports, bytes(probe.raw)


def check_case(ident, requirement, expected, observed, problems, effects=0):
    return {
        "id": ident,
        "requirement": requirement,
        "expected": expected,
        "observed": observed,
        "outcome": "failed" if problems else "passed",
        "privileged_effects": effects,
        "problems": problems,
    }


EXIT_CODES = {"passed": 0, "failed": 1, "untested": 3}


def summary(cases):
    kinds = ("passed", "failed", "untested", "not_applicable")
    return ", ".join(f"{sum(c['outcome'] == kind for c in cases)} {kind}" for kind in kinds)


def finish(out_path, cases):
    outcome = common.overall(cases)
    common.write_report(out_path, "ipc", outcome, cases, sandbox="required (S7): synthetic data only")
    print(f"ipc: {summary(cases)}")
    return EXIT_CODES[outcome]


def not_applicable_case(ident, requirement, expected, reason):
    return {
        "id": ident,
        "requirement": requirement,
        "expected": expected,
        "observed": f"not run: {reason}",
        "outcome": "not_applicable",
        "privileged_effects": 0,
    }


def orphan(binaries, data_dir, program, mode, hold_stdin, stderr):
    """SIGKILL the controller and report whether its child outlived it."""
    argv = [binaries["probe"], "hold", binaries[program], data_dir] + ([mode] if mode else [])
    if mode == "plain":
        # Standalone negative control. Channel.open now refuses an unprotected
        # child, so orphan a pipe reader with a disposable Python parent.
        argv = [sys.executable, "-c", """
import json, subprocess, sys
child = subprocess.Popen(["/bin/cat"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
child.stdin.write(b"hello")
child.stdin.flush()
print(json.dumps(dict(event="child", case="control", pid=child.pid,
                      replies=[child.stdout.read(5).hex()])), flush=True)
sys.stdin.readline()
"""]
    probe = Probe(argv, common.child_env(), (), stderr)
    writer = None
    child = None
    try:
        line = probe.next()
        child = line["pid"]
        if not child or line["replies"] != [b"hello".hex()]:
            raise RuntimeError("the held child did not answer")
        if hold_stdin:
            # A second writer keeps end of input from ever reaching the child,
            # which is what a hung child looks like to its parent's death.
            writer = os.open(f"/proc/{child}/fd/0", os.O_WRONLY | os.O_NONBLOCK)
        probe.process.kill()
        probe.process.wait(timeout=10)
        return not wait_dead(child, 3)
    finally:
        probe.stop()
        if child and process_state(child) not in (None, "Z"):
            os.kill(child, signal.SIGKILL)
        if writer is not None:
            os.close(writer)


def orphan_cases(binaries, data_dir, stderr):
    linux = common.os_key() == "linux"
    cases = []
    survived = orphan(binaries, data_dir, "renderer", "", False, stderr)
    cases.append(
        check_case(
            "sigkill_controller_idle",
            "E00-REQ-16",
            "child gone",
            "child survived" if survived else "child gone",
            ["the renderer outlived the controller"] if survived else [],
        )
    )
    if not linux:
        cases.append(
            not_applicable_case(
                "sigkill_controller_hung",
                "E00-REQ-16",
                "child gone",
                "macOS has no parent-death signal. Known limit, not measured: "
                "a hung renderer outlives a killed controller",
            )
        )
        return cases
    survived = orphan(binaries, data_dir, "renderer", "", True, stderr)
    cases.append(
        check_case(
            "sigkill_controller_hung",
            "E00-REQ-16",
            "child gone",
            "child survived" if survived else "child gone",
            ["the renderer outlived the controller without end of input"] if survived else [],
        )
    )
    # Control: a child without PDEATHSIG must survive, or the case above proves nothing.
    survived = orphan(binaries, data_dir, "testchild", "plain", True, stderr)
    cases.append(
        check_case(
            "sigkill_controller_control",
            "E00-REQ-16",
            "unprotected child survives",
            "unprotected child survives" if survived else "unprotected child gone",
            [] if survived else ["the control could not detect a surviving child"],
        )
    )
    return cases


def remaining(end):
    seconds = end - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("direct renderer exchange timed out")
    return seconds


def read_exact(stream, count, end):
    data = bytearray()
    while len(data) < count:
        if not select.select([stream], [], [], remaining(end))[0]:
            raise TimeoutError(f"direct renderer read timed out after {len(data)} of {count} bytes")
        part = stream.read(count - len(data))
        if not part:
            break
        data += part
    return bytes(data)


def low_limit_command(extra_fd, *argv):
    # Only the launcher changes its limit. exec preserves its pid and fd 128.
    launcher = """
import os, resource, sys
os.dup2(int(sys.argv[1]), 128, inheritable=True)
_, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
resource.setrlimit(resource.RLIMIT_NOFILE, (64, hard))
if resource.getrlimit(resource.RLIMIT_NOFILE)[0] != 64 or not os.get_inheritable(128):
    sys.exit(1)
os.execv(sys.argv[2], sys.argv[2:])
"""
    return [sys.executable, "-I", "-S", "-c", launcher, str(extra_fd), *map(str, argv)]


def high_fd_case(binaries, data_dir, extra_fd, stderr):
    """The fd_list child deliberately does no descriptor cleanup of its own."""
    argv = low_limit_command(extra_fd, binaries["probe"], "hold", binaries["testchild"], data_dir, "fd_list")
    probe = Probe(argv, common.child_env(), (extra_fd,), stderr)
    problems = []
    try:
        line = probe.next()
        if 128 not in descriptors(probe.process.pid):
            problems.append("calibration failed: controller lacks fd 128 above RLIMIT_NOFILE 64")
        if line["replies"] != [b"0\n1\n2\n".hex()] or descriptors(line["pid"]) != [0, 1, 2]:
            problems.append("controller leaked descriptors to fd_list with fd 128 above RLIMIT_NOFILE 64")
        probe.go()
        if probe.process.wait(timeout=10) != 0:
            problems.append("controller failed to close the low-limit channel")
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        problems.append(f"controller with fd 128 above RLIMIT_NOFILE 64: {error}")
    finally:
        probe.stop()
    return check_case("controller_high_fd", "E00-REQ-14", "sealed", "failed" if problems else "sealed", problems)


def maximum_render(start, ready, ids):
    """A dead renderer may still have a /proc entry but no address space."""
    # 16 descriptor bytes + 4094 * 4098 RGBA pixels fill the 64 MiB
    # reply limit exactly. Read the limits while that reply is in flight.
    import resource

    width, height = 4094, 4098
    size = 64 * 1024 * 1024
    problems = []
    limits, peak, out = {}, None, b""
    try:
        with start(os.getpid()) as (process, end):
            if read_exact(process.stdout, len(ready), end) != ready:
                raise RuntimeError("missing confinement claim for maximum render")
            process.stdin.write(message(KIND_REQUEST, OP_RENDER, *ids, struct.pack(">III", 1, width, height)))
            if not select.select([process.stdout], [], [], remaining(end))[0]:
                raise TimeoutError("maximum render timed out")
            limits = {
                name: resource.prlimit(process.pid, getattr(resource, "RLIMIT_" + name))
                for name in ("CORE", "NOFILE", "AS")
            }
            if limits != {"CORE": (0, 0), "NOFILE": (16, 16), "AS": (268435456, 268435456)}:
                problems.append("the kernel limits differ from the renderer policy")
            lines = Path(f"/proc/{process.pid}/status").read_text().splitlines()
            peak = next((int(line.split()[1]) for line in lines if line.startswith("VmPeak:")), None)
            if peak is None:
                problems.append("VmPeak unavailable during maximum render")
            out, err = process.communicate(timeout=remaining(end))
            head = message(KIND_REPLY, OP_RENDER, *ids, length=size) + frame_desc(width, height)
            if process.returncode or err or len(out) != HEADER.size + size or not out.startswith(head):
                problems.append("the largest allowed frame did not complete under the address space limit")
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        problems.append(f"maximum render stopped ({type(error).__name__})")
    case = check_case("renderer_limits", "E00-REQ-19", size, max(0, len(out) - HEADER.size), problems)
    case.update(limits=limits, peak_virtual_kib=peak)
    return case


def renderer_cases(renderer, reference, marker, extra_fd):
    """The renderer spoken to directly, with bytes this file builds itself.

    The controller is not involved, so the renderer's own startup hygiene and
    its codec are checked on their own.
    """
    ids = (0x1122334455667788, 42, 9)
    cases = []

    @contextmanager
    def start(parent, low_limit=False):
        end = time.monotonic() + RENDERER_TIMEOUT_S
        argv = [str(renderer), str(parent)]
        with subprocess.Popen(
            low_limit_command(extra_fd, *argv) if low_limit else argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env={"SYNTHETIC_SECRET": marker},
            pass_fds=(extra_fd,),
            bufsize=0,
        ) as process:
            try:
                yield process, end
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()

    with start(os.getpid()) as (process, end):
        problems = []
        ready = read_exact(process.stdout, HEADER.size + 12, end)
        if len(ready) != HEADER.size + 12:
            status = process.wait(timeout=remaining(end))  # a short read means its stdout is closed
            raise RuntimeError(f"renderer did not send a complete Ready (exit {status})")
        _, _, abi = struct.unpack(">III", ready[HEADER.size:])
        linux = common.os_key() == "linux"
        expected = struct.pack(">III", 1, 31, max(1, abi)) if linux else struct.pack(">III", 2, 41, 0)
        if ready != message(KIND_READY, 0, 0, 0, 0, expected):
            problems.append("the Ready message differs from the layout")
        held = descriptors(process.pid, timeout=remaining(end))
        if held != [0, 1, 2]:
            problems.append(f"the renderer still holds descriptors {held}")
        # Both requests fit in PIPE_BUF. Even a stalled reader must not block us.
        os.set_blocking(process.stdin.fileno(), False)
        def send(data):
            remaining(end)
            if process.stdin.write(data) != len(data):
                raise RuntimeError("direct renderer pipe rejected a short request")

        send(message(KIND_REQUEST, OP_PING, *ids, b"abc"))
        if read_exact(process.stdout, HEADER.size + 3, end) != message(KIND_REPLY, OP_PING, *ids, b"abc"):
            problems.append("the ping reply does not echo session, origin and request")
        send(message(KIND_REQUEST, OP_RENDER, *ids, struct.pack(">III", 1, 5, 3)))
        frame = frame_desc(5, 3) + expected_pixels(reference, 5, 3)
        want = message(KIND_REPLY, OP_RENDER, *ids, frame)
        if read_exact(process.stdout, len(want), end) != want:
            problems.append("the rendered frame differs from the independent reference")
        out, err = process.communicate(timeout=remaining(end))
        status = process.returncode
    if (status, out, err) != (0, b"", b""):
        problems.append(f"end of input: status {status}")
    cases.append(check_case("renderer_direct", "E00-REQ-14", "allowed", "allowed", problems))

    if linux:
        cases.append(maximum_render(start, ready, ids))

    problems = []
    with start(os.getpid(), low_limit=True) as (process, end):
        if read_exact(process.stdout, len(ready), end) != ready:
            problems.append("renderer failed before Ready with fd 128 above RLIMIT_NOFILE 64")
        else:
            held = descriptors(process.pid, timeout=remaining(end))
            if held != [0, 1, 2]:
                problems.append(f"renderer holds {held} with fd 128 above RLIMIT_NOFILE 64")
        out, err = process.communicate(timeout=remaining(end))
        if (process.returncode, out, err) != (0, b"", b""):
            problems.append(f"low-limit renderer exchange failed, status {process.returncode}")
    cases.append(check_case("renderer_high_fd", "E00-REQ-14", "closed", "failed" if problems else "closed", problems))

    def refused(ident, parent, data, status_wanted, code):
        with start(parent) as (process, end):
            out, err = process.communicate(data, timeout=remaining(end))
            status = process.returncode
        problems = []
        if status != status_wanted:
            problems.append(f"status {status}, expected {status_wanted}")
        if err != code + b"\n":
            problems.append("stderr is not exactly the fixed code")
        if out not in (b"", ready):
            problems.append("it answered")
        observed = "denied" if status != 0 else "allowed"
        cases.append(check_case(ident, "E00-REQ-15", "denied", observed, problems))

    harden, protocol = b"renderer: confine_failed:parent", b"BBR-PROTOCOL"
    refused("renderer_wrong_parent", os.getpid() + 1, b"", 3, harden)
    refused("renderer_bad_magic", os.getpid(), message(1, 1, *ids, magic=b"XXXX"), 4, protocol)
    refused("renderer_oversized", os.getpid(), message(1, 1, *ids, length=65537), 4, protocol)
    refused("renderer_truncated", os.getpid(), message(1, 1, *ids, length=9) + b"ab", 4, protocol)
    return cases


def run_check(out_path):
    out_path = Path(out_path)
    out_path.unlink(missing_ok=True)
    compiler = common.compiler_path()
    binaries = build(compiler)
    if binaries is None:
        common.write_report(out_path, "ipc", "failed", [], reason="build failed")
        return 1
    with open(REFERENCE, "rb") as handle:
        reference = json.load(handle)
    linux = common.os_key() == "linux"
    marker = "marker-" + secrets.token_hex(16)
    cases = []
    stdout = b""
    with tempfile.TemporaryDirectory(prefix="ipc-probe-") as base:
        data_dir = Path(base)
        files = {name: f"synthetic {name} content\n".encode() for name in ("granted", "other")}
        files["large"] = b"x" * 70000
        files["big"] = b"y" * 65536
        for name, content in files.items():
            (data_dir / f"{name}.txt").write_bytes(content)
        # No session may read it. A FIFO without a writer blocks whoever opens it, so an
        # open that the controller does not count still stops the run.
        os.mkfifo(data_dir / "secret.txt")
        extra_path = data_dir / "inherited.txt"
        extra_path.write_text("synthetic inherited descriptor\n")
        extra_fd = os.open(extra_path, os.O_RDONLY)
        os.set_inheritable(extra_fd, True)
        log_path = data_dir / "stderr.log"
        try:
            with open(log_path, "wb") as log:
                try:
                    cases, stdout = run_cases(
                        binaries, data_dir, expected_cases(reference, files, linux), marker, extra_fd, log
                    )
                    if not linux:
                        reason = "only Linux lets a child choose its tracer (PR_SET_PTRACER)"
                        cases += [not_applicable_case(name, "E00-REQ-16", "denied", reason) for name in LINUX_ONLY]
                    cases.append(high_fd_case(binaries, data_dir, extra_fd, log))
                    cases += orphan_cases(binaries, data_dir, log)
                    cases += renderer_cases(binaries["renderer"], reference, marker, extra_fd)
                except (RuntimeError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
                    print(f"ipc: harness stopped: {type(error).__name__}: {error}", file=sys.stderr)
                    cases.append(
                        check_case("harness", "E00-REQ-18", "complete", "stopped", [str(error)])
                    )
        finally:
            os.close(extra_fd)
        logged = log_path.read_text(errors="replace")

    problems = []
    if bad_log_lines(logged):
        # The lines themselves are not echoed: they are what must not be printed.
        problems.append(f"{len(bad_log_lines(logged))} controller log lines outside the fixed forms")
    found = leaked(
        marker,
        {"stdout": stdout, "stderr": logged.encode(), "report": json.dumps(cases).encode()},
    )
    if found:
        problems.append(f"the secret marker appears in: {', '.join(found)}")
        cases = [case_ for case_ in cases if marker not in json.dumps(case_)]
    cases.append(check_case("secret_and_log_hygiene", "E00-REQ-14", "clean", "dirty" if problems else "clean", problems))

    failed = [c for c in cases if c["outcome"] == "failed"]
    for entry in failed:
        for problem in entry.get("problems", []):
            print(f"ipc: {entry['id']}: {problem}", file=sys.stderr)
    return finish(out_path, cases)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="ipc_probe.py", description=__doc__)
    parser.add_argument("--out", help="report path (default out/<os>/ipc.json)")
    args = parser.parse_args(argv)
    out_path = Path(args.out) if args.out else common.ROOT / "out" / common.os_key() / "ipc.json"
    return run_check(out_path)


if __name__ == "__main__":
    sys.exit(main())
