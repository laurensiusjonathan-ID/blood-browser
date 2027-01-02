"""E00-S7. Synthetic, disposable fixtures only. Exit 3 means untested."""

import argparse
import errno
import json
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import common
import sandbox_fixture

PROGRAMS = {
    "controller": "browser.controller.probe.main",
    "renderer": "browser.renderer.main",
    "sandbox": "testchild.sandbox.main",
    "unconfined": "testchild.unconfined.main",
}
ALLOWED = {"read", "list"}
LANDLOCK = {"read", "list", "old", "marker", "symlink", "passwd", "environ", "parent_pipe", "peer_pipe"}
MUTATIONS = {"create", "create_outside", "mkdir", "unlink"}
OPERATIONS = (
    "read list marker symlink old passwd create create_outside write mkdir unlink stat "
    "socket_inet socket_inet6 socket_unix connect sendto bind listen exec fork ptrace signal_parent signal_peer setpgid setsid"
).split()
LINUX = "path environ parent_pipe peer_pipe clone process_vm_readv process_vm_writev set_ptracer".split()
# Match the actual startup trace to avoid relying on loader syscall counts.
INJECT = {
    "pdeathsig": "prctl(PR_SET_PDEATHSIG",
    "parent": "getppid(",
    "close_fds": "close_range(",
    "threads": 'openat(AT_FDCWD, "/proc/self/status"',
    "no_new_privs": "prctl(PR_SET_NO_NEW_PRIVS",
    "landlock_abi": "landlock_create_ruleset(NULL",
    "landlock_create": "landlock_create_ruleset({",
    "landlock_grant": 'openat(AT_FDCWD, "{grant}"',
    "landlock_rule": "landlock_add_rule(",
    "landlock_restrict": "landlock_restrict_self(",
    "rlimit_core": "prlimit64(0, RLIMIT_CORE",
    "rlimit_nofile": "prlimit64(0, RLIMIT_NOFILE",
    "rlimit_as": "prlimit64(0, RLIMIT_AS",
    "seccomp": "seccomp(",
}


def case(name, expected, observed, mechanism, code=None, requirement=19, outcome=None, **data):
    return dict(id=name, requirement=f"E00-REQ-{requirement}", expected=expected, observed=observed,
                mechanism=mechanism, errno=code, outcome=outcome or ("passed" if expected == observed else "failed"),
                **data)


def operation(op, confined, control, linux, *, fork_calibrated=False, no_grant=False):
    mechanism = ("Landlock" if op in LANDLOCK else "seccomp") if linux else "Seatbelt"
    code = confined["errno"]
    want = "allowed" if op in ALLOWED and not no_grant else "denied"
    observed = "allowed" if code == 0 else "denied" if code in (errno.EPERM, errno.EACCES) else "unknown"
    required = (0,) if want == "allowed" else (errno.EACCES, errno.EPERM)
    if linux and want == "denied":
        required = (errno.EACCES,) if op in LANDLOCK else (errno.EPERM,)
    effect = op if op in ("sendto", "bind", "listen") else None
    ok = (not confined.get("network_effect") and confined["status"] == 0 and code in required and confined["live_peer"]
          and confined.get("stage") in (None, "fork") and not confined["connected"] and confined["clean"] and confined["unchanged"])
    control_ok = (control.get("network_effect") == effect and control["status"] == 0 and control["live_peer"]
                  and control["clean"] and control["connected"] == (op == "connect")
                  and control["unchanged"] == (op not in MUTATIONS))
    calibrated = control_ok and control["errno"] == 0
    extra = {}
    if op == "helper_attach":
        # The fork case establishes that the harness can start a helper.
        # PT_ATTACH may be independently prohibited on the Mac running CI.
        ok = ok and not linux and confined.get("stage") == "fork"
        attach = control_ok and control.get("stage") == "attach"
        calibrated = fork_calibrated and attach and control["errno"] in (0, errno.EPERM)
        extra.update(fork_calibrated=fork_calibrated, control_errno=control["errno"])
        if attach and control["errno"] == errno.EPERM:
            extra["note"] = "macOS also refuses the attach without the sandbox"
    outcome = "passed" if ok and calibrated else "failed"
    if ok and not calibrated and control_ok and control["errno"] != 0 and op not in ("marker", "socket_inet"):
        outcome = "untested"
    name = "no_grant_" + op if no_grant else op
    return case(name, want, observed, mechanism, code, outcome=outcome, confined=confined, control=control, **extra)


def operations(bins, linux):
    fork_calibrated = False
    paired = OPERATIONS + (LINUX if linux else ["helper_attach"])
    no_grant = ["read", "list", "marker", "passwd"]
    if linux:
        no_grant.extend(["environ", "parent_pipe", "peer_pipe"])
    for op, flags in [(op, []) for op in paired] + [(op, ["no_grant"]) for op in no_grant]:
        # A synthetic environment even for the parent targeted by the environ probe.
        result = common.run_child(
            ["/usr/bin/env", "-i", "SYNTHETIC=fixture", sys.executable, sandbox_fixture.__file__,
             bins["sandbox"], bins["unconfined"], op, *flags], cwd=common.ROOT,
        )
        if result.returncode:
            name = "no_grant_" + op if flags else op
            yield case(name, "allowed" if name in ALLOWED else "denied", "fixture unavailable",
                       "fixture", outcome="untested", status=result.returncode)
        else:
            row = operation(op, *json.loads(result.stdout), linux, fork_calibrated=fork_calibrated, no_grant=bool(flags))
            if op == "fork":
                fork_calibrated = row["outcome"] == "passed"
            yield row


def claim_ok(row, linux):
    return (row["layers"] == 31 and row["abi"] >= 1) if linux else (row["layers"] == 41 and row["abi"] == 0)


def controller(bins, program, root, mode):
    args = [bins["controller"], "sandbox", program, root, mode]
    if mode == "inherited":
        args = [sys.executable, sandbox_fixture.__file__, "inherited", *args]
    result = common.run_child(args, cwd=root)
    if result.returncode:
        raise ValueError("controller exit")
    rows = [json.loads(line) for line in result.stdout.splitlines()]
    for row in rows:
        pid = row["pid"]
        row["gone"] = row["reaped"] and not Path(f"/proc/{pid}").exists() if common.os_key() == "linux" else None
    return rows, result


def refused(row):
    return (row["fault"] == "unconfined" and row["sent"] == row["dispatched"] == 0
            and row["gone"] is not False)


def gate_cases(bins, root, linux):
    causes = {"wrong": "claim"}
    if linux:
        # In a container an existing filter cannot be removed. The pure
        # decision tests also exercise the unfiltered and privileged states.
        fields = dict(line.split(":", 1) for line in Path("/proc/thread-self/status").read_text().splitlines()
                      if ":" in line)
        mode_check = "seccomp_count" if int(fields["Seccomp"]) == 2 else "seccomp_mode"
        causes.update(liar=mode_check if int(fields["NoNewPrivs"]) else "no_new_privs",
                      nnp=mode_check, inherited="seccomp_count", descriptor="descriptors")
    else:
        causes.update(liar="seatbelt", outside="file_read", network="network")
    for mode, expected in causes.items():
        executable = bins["sandbox" if mode == "descriptor" else "unconfined"]
        (row,), _ = controller(bins, executable, root, mode)
        valid = row["layers"] == 0 if mode == "wrong" else claim_ok(row, linux)
        ok = valid and refused(row) and row["cause"] == expected
        yield case(mode, expected, row["cause"], "controller", requirement=20, launch=row,
                   outcome="passed" if ok else "failed")
    for mode in ("crash", "cancel"):
        (first, second), _ = controller(bins, bins["sandbox"], root, mode)
        verified = all(claim_ok(r, linux) and not r["cause"] and r["sent"] == 0 and r["gone"] is not False
                       for r in (first, second))
        fault, status = ("closed", "code 101") if mode == "crash" else ("cancelled", "code 0")
        ok = (verified and first["pid"] != second["pid"] and first["reply"] == "0101"
              and first["dispatched"] == 2 and first["fault"] == fault and first["exit"] == status
              and second["dispatched"] == 1 and second["reply"] == "0100" and second["exit"] == "code 0")
        yield case(mode, "new grant only", "new grant only" if ok else "unexpected session",
                   "controller", launches=[first, second])


def occurrence(lines, prefix):
    start = prefix.split("(")[0] + "("
    count = 0
    for line in lines:
        if line.startswith(start):
            count += 1
            if line.startswith(prefix):
                return f"{start[:-1]}:error=EPERM:when={count}"
    return None


TRACE_DONE = re.compile(r"^\+\+\+ (exited with \d+|killed by \S+.*) \+\+\+$")


def trace_complete(lines):
    """strace writes its exit line last; before that the log is not evidence."""
    tail = next((line for line in reversed(lines) if line.strip()), "")
    return bool(TRACE_DONE.match(tail))


def finished_trace(path, timeout=5.0):
    """-D detaches strace, so read until the log carries its final line."""
    end = time.monotonic() + timeout
    while True:
        lines = path.read_text(errors="replace").splitlines() if path.exists() else []
        if trace_complete(lines) or time.monotonic() >= end:
            return lines
        time.sleep(0.002)


def trace(bins, root, command, target, injection=None):
    # -DD keeps the tracee a direct child of Channel.open and strace in its
    # own process group, so the controller's group kill cannot cut off the
    # log. No product hooks.
    path = root / "trace"
    path.unlink(missing_ok=True)
    wrapper = root / "launch"
    argv = [command, "-DD", "-s", "512", "-o", path]
    if injection:
        argv.extend(["-e", "inject=" + injection])
    wrapper.write_text('#!/bin/sh\nexec ' + shlex.join(list(map(str, argv + [bins[target]]))) + ' "$@"\n')
    wrapper.chmod(0o700)
    (row,), result = controller(bins, wrapper, root, target)
    return row, result.stderr, finished_trace(path)


def stdin_reads(lines):
    return sum(bool(re.match(r"(?:read|readv|pread64|preadv|preadv2)\(0,", line)) for line in lines)


def startup(lines, renderer):
    """Trace the actual startup order. Require successful installation before any input."""
    def succeeded(name):
        return next((i for i, line in enumerate(lines)
                     if line.startswith(name + "(") and re.search(r"= 0$", line)), None)

    restrict = succeeded("landlock_restrict_self")
    filter_at = succeeded("seccomp")
    rules = sum(line.startswith("landlock_add_rule(") for line in lines)
    return (restrict is not None and filter_at is not None and restrict < filter_at
            and rules == (0 if renderer else 1) and not stdin_reads(lines[:filter_at])
            and stdin_reads(lines[filter_at + 1:]) > 0)


def trace_cases(bins, root, target):
    command = shutil.which("strace")
    renderer = target == "renderer"
    baseline = []
    if command:
        row, _, baseline = trace(bins, root, command, target)
        complete = trace_complete(baseline)
        ok = (complete and startup(baseline, renderer) and claim_ok(row, True) and row["gone"]
              and row["exit"] == "code 0" and row["dispatched"] == 1
              and row["reply"] == ("2a" if renderer else "0100"))
        yield case(target + "_startup", "confined before input", "confined before input" if ok else "invalid startup",
                   "strace", requirement=20, launch=row,
                   rules=sum(line.startswith("landlock_add_rule(") for line in baseline),
                   restricted=any(line.startswith("landlock_restrict_self(") for line in baseline),
                   trace_complete=complete)
    for layer, prefix in INJECT.items():
        if renderer and layer in ("landlock_grant", "landlock_rule"):
            continue
        name = target + "_inject_" + layer
        injection = occurrence(baseline, prefix.replace("{grant}", str(root / "current")))
        if not injection:
            yield case(name, "refused", "no matching baseline trace", "strace",
                       requirement=20, outcome="untested")
            continue
        row, err, lines = trace(bins, root, command, target, injection)
        complete = trace_complete(lines)
        reads = stdin_reads(lines)
        writes = sum(bool(re.match(r"writev?\(1,", line)) for line in lines)
        match = re.search(rb"confine_failed:([a-z_]+)", err)
        actual = match[1].decode() if match else None
        injected = any("EPERM" in line and "(INJECTED)" in line for line in lines)
        ok = (complete and refused(row) and actual == layer and injected and reads == writes == 0
              and row["exit"] == "code 3" and not row["layers"] and "+++ exited with 3 +++" in lines)
        yield case(name, "refused", "refused" if ok else "unexpected startup",
                   "strace", errno.EPERM if injected else None, 20, layer=actual,
                   stdin_reads=reads, stdout_writes=writes, launch=row, trace_complete=complete)


def injections(bins, root, linux):
    if not linux:
        yield case("injection", "Linux", "Linux strace only", "strace", requirement=20, outcome="not_applicable")
        return
    for target in ("renderer", "sandbox"):
        yield from trace_cases(bins, root, target)


def build():
    compiler = common.compiler_path()
    bins = {}
    for name, entry in PROGRAMS.items():
        path = common.ROOT / "out" / "bin" / ("sandbox-" + name)
        result = common.run_child([compiler, "build", entry, "-o", path], cwd=common.ROOT)
        if result.returncode:
            sys.stderr.buffer.write(result.stdout + result.stderr)
            return None
        bins[name] = path
    return bins


def run_check(out_path):
    out_path = Path(out_path)
    out_path.unlink(missing_ok=True)
    linux = common.os_key() == "linux"
    cases = []
    try:
        bins = build()
        if not bins:
            cases.append(case("build", "built", "failed", "Blood"))
        else:
            cases.extend(operations(bins, linux))
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve()
                marker = sandbox_fixture.populate(root)
                cases.extend(gate_cases(bins, root, linux))
                cases.extend(injections(bins, root, linux))
                if marker in json.dumps(cases).encode():
                    cases = [case("marker", "absent", "leaked", "report")]
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        cases.append(case("harness", "complete", type(error).__name__, "fixture"))
    outcome = common.overall(cases)
    for c in cases:
        if c["outcome"] in ("failed", "untested"):
            details = c.get("confined", {})
            layer = details.get("layer", c.get("layer"))
            print(f"sandbox: {c['id']} {c['outcome']} ({c['observed']}, errno={c['errno']}, "
                  f"layer={layer}, status={details.get('status')})", file=sys.stderr)
    active = next((c["launches"][0] for c in cases if c.get("launches") and c["outcome"] == "passed"), {})
    common.write_report(
        out_path, "sandbox", outcome, cases, requirements=["E00-REQ-19", "E00-REQ-20", "E00-REQ-21"],
        active_layers=active.get("layers"), landlock_abi=active.get("abi") if linux else None,
        policy=dict(core=0, nofile=16, address_space=268435456 if linux else None,
                    grant="one read-only fixture directory, none in renderer",
                    layers="PDEATHSIG, close_range, NoNewPrivs, Landlock, rlimits, seccomp" if linux
                    else "descriptor cleanup, rlimits, Seatbelt"),
        verification="Landlock and filter contents are not externally visible. /proc checks NoNewPrivs, Seccomp and fds."
        if linux else "sandbox_check verifies active sandbox, outside reads and outbound networking.",
    )
    print("sandbox: " + ", ".join(f"{sum(c['outcome'] == k for c in cases)} {k}"
                                  for k in ("passed", "failed", "untested", "not_applicable")))
    return {"passed": 0, "failed": 1, "untested": 3}[outcome]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    common.exit_on_signals()
    return run_check(args.out or common.ROOT / "out" / common.os_key() / "sandbox.json")


if __name__ == "__main__":
    sys.exit(main())
