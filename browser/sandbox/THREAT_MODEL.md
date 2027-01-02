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

## Baseline clients in E00-S8

`browser.headless --isolated --output FILE` and `browser.desktop --baseline-probe`
are the first production clients of `browser.controller`. Both start
`browser.renderer` exclusively through `browser.controller.open_renderer` (which
calls `Channel.open`) with an empty environment, zero resource grants and kernel
confinement verification before sending `OP_RENDER`. `browser.desktop` opens the
renderer before initializing `ui.Window`, so the child is forked while desktop is
single-threaded and holds no display or GPU descriptors. If confinement is
refused, neither client requests a frame, uploads pixels or writes an output
file; both print a refusal diagnostic to stderr and exit 3 with no fallback.

What stays unprotected:

- All limits in "Limits of controller verification" still apply to both clients:
  Linux `/proc` cannot inspect Landlock rules or seccomp BPF instructions,
  macOS uses private `sandbox_check` APIs without `PDEATHSIG` or `RLIMIT_AS`,
  and neither check detects a pre-confinement helper or a substituted binary
  that installs a permissive filter and lies in `Ready`.
- Both client processes themselves run unconfined. `browser.desktop` holds
  display-server and GPU access; `browser.headless` holds filesystem write
  access to `--output FILE`. Any bug in `browser.ipc` frame validation,
  `Presenter`, the UI/GPU stack or the PNG encoder when handling opaque RGBA8
  bytes from a compromised renderer executes with the client's privileges.
- `--renderer PATH` selects which executable `Channel.open` spawns. It never
  weakens or skips confinement verification, but trusting the installed
  renderer binary (and preventing binary substitution on disk) remains a
  packaging and release-integrity problem for E03.
- The external checks in `tools/baseline.py` (`/proc/<pid>/status`,
  `/proc/<pid>/fd`, `/proc/<pid>/io` and `strace -f` on Linux) verify
  measurement integrity for the harness; they are not a runtime security
  boundary.
- The harness's combined desktop memory sum discovers processes via the
  parent-child tree, process group and environment mark. A helper that detaches
  from the process tree, changes its process group and clears its environment
  is not counted.
- `browser.desktop --baseline-probe` polls its renderer's liveness via
  `Channel.check_alive` (non-blocking `waitid`) about every 250 ms and once at
  close, reporting `desktop: renderer_lost` and exiting 1 if the child dies.

## Local document test in E01-S1

The new assets are the selected synthetic document and files outside the
developer's chosen directory. The name crosses from the CLI into the
controller. File bytes and the relative name cross into the renderer only
after the controller has verified confinement. Content comes back across
an untrusted pipe. Only the requested JSON result goes to stdout. Failures
produce a fixed code and reports retain verdicts without paths or content.

- The controller validates every component before opening the root once.
  It accepts a symlink for this trusted root. Each subsequent openat names
  one component relative to a pinned directory, with NOFOLLOW, CLOEXEC,
  NONBLOCK and DIRECTORY for intermediate components. The final descriptor
  must be regular and at most 1 MiB by fstat. The read on that descriptor
  probes at most one additional byte to detect growth. All descriptors
  close before spawn. The child receives no grants.
- Begin, consecutive offset chunks and End share one session, origin,
  request id and deadline. The 64 KiB payload limit still applies to each
  request fragment. Only the confined renderer parses HTML and resolves
  links. No destination triggers another read or network request.
- The controller caps the single reply before buffering it, then checks
  UTF-8, field lengths, item count, tags and exact consumption before JSON
  encoding. The cap accounts for text and destinations plus a relative
  prefix of up to 1024 bytes per link and binary framing. A compromised
  renderer can still lie about content within those limits.
- Hard links and mounts can alias objects from elsewhere. Trust the
  developer to select and maintain the root and its contents. A user able
  to rename or replace the root or move a pinned directory can change what
  lies beneath that pathname. Open descriptors pin objects, without
  providing a snapshot against concurrent writes. Parser bugs and resource
  exhaustion inside confinement remain risks. E03 must reassess these
  assumptions and limits before untrusted input.

Run `python3 tools/document_probe.py` on each OS. It checks refusals,
symlink replacement, boundary sizes, malformed transfers and a calibrated
outbound denial. Linux also traces resolved opens, writes during refused
launch and both processes' network calls. No macOS syscall trace is claimed.
Desktop document loading and Bloodwright are outside this story.
