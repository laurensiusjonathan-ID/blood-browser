# Renderer confinement in E00-S7

Protect the controller, its environment and pipes, other sessions, profile files
and the network from a renderer compromised after startup. Trust the kernel,
loader, controller and renderer executable through confinement. Use synthetic
fixtures only. E03 must repeat the checks on the release package.

The controller passes an explicit environment and seals inherited descriptors.
Each renderer closes extra descriptors, checks its parent, applies resource
limits and confines itself before reading stdin. Production grants no path.
The test child runs with either no grant or one canonical read-only fixture
directory. The controller checks Ready fields and kernel evidence before
sending a request. Failure ends the channel. Replacements start afresh.

## Limits of controller verification

On Linux x86-64, parent death triggers SIGKILL. A single thread installs
NoNewPrivs, Landlock (ABI 1 minimum) and a seccomp allowlist. The controller
checks NoNewPrivs, filter mode, an increased filter count and descriptors 0–2.
It cannot observe Landlock or identify a filter's instructions. A substituted
program can pass by installing its own permissive filter with NoNewPrivs,
keeping only standard descriptors and falsely claiming Landlock in Ready.
Executable mappings remain possible. Limits on core dumps, descriptors and
address space leave CPU and thread exhaustion risks.

On macOS the controller checks Seatbelt membership, outside file reads and
outbound networking. The child enumerates and closes extra descriptors.
The controller does not check the child's descriptor list or syscall rules.
The profile uses private APIs. There is no equivalent address space cap or
parent-death signal here. A hung child may survive a killed controller.

Neither controller check detects a helper started before confinement.
The IPC grandchild fixture demonstrates that an accepted child can have one.
The production renderer starts none. Verifying the packaged executable and
trusting its startup code remain necessary.

## macOS evidence

Default denial alone is not enough. In CI run 53237687223 (macOS 15, arm64) it
blocked connect, fork, exec, signals to others and outside file access, but
permitted IPv4, IPv6 and Unix socket creation, PT_TRACE_ME, setpgid and setsid.
The profile therefore also denies these syscalls by number, along with process
creation, exec and socket operations including bind, listen and UDP send. In CI
run 53240642826 each operation the probe tries, listen included, failed with
EPERM. The list also names calls the probe does not try, such as accept,
sendfile, connectx, `__mac_execve` and the necp, nexus and channel calls. A unit
test pins the list; that macOS refuses those calls is not measured.

In both runs the confined helper attempt stopped at fork. The control forked
but macOS refused the helper's attach with EPERM. The probe requires an
independently calibrated fork denial in the same run and records the control's
attach result separately. It cannot establish what a pre-existing tracer
could do from a fork denial.

## Regression evidence

Run `python3 tools/sandbox_probe.py` and `python3 tools/ipc_probe.py` on each
target. The sandbox report records paired results, errno and external checks
for mutations and network effects. Three operation fixtures receive an
already-open loopback socket on fd 0 to exercise sendto, bind and listen.
The renderer receives pipes. Linux traces and fault injections cover both
the actual renderer and the single-grant test child. The IPC report includes
the maximum-size Linux frame and measured kernel limits. An unavailable
required probe leaves the isolation result untested.
