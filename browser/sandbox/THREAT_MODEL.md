# Renderer confinement in E00-S7

Protect the controller, its environment and pipes, other sessions, profile files
and the network from a renderer compromised after startup. The kernel, loader,
controller and renderer executable up to the first input must be trusted.
Use synthetic fixtures only. E03 must repeat the checks on the release package.

The controller passes an explicit environment and seals inherited descriptors.
Each renderer closes extra descriptors, checks its parent, applies resource
limits and confines itself before reading stdin. Production grants no path.
Only the test child gets a single canonical read-only fixture directory.
The controller checks the Ready fields and kernel evidence before sending a
request. Failure ends the channel. Replacements start from a fresh policy.

On Linux x86-64, parent death triggers SIGKILL. A single thread installs
NoNewPrivs, Landlock (ABI 1 minimum) and a seccomp allowlist. The controller
checks NoNewPrivs, filter mode, an increased filter count and descriptors 0–2.
It cannot observe Landlock or identify a filter's instructions. A substituted
executable could lie. The paired operation tests and startup fault injections
cover the built binaries. Executable mappings remain possible. Limits on core
dumps, descriptors and address space leave CPU and thread exhaustion risks.

On macOS, Seatbelt denies by default. The controller checks sandbox membership,
outside file reads and outbound networking. The private APIs and profile may
change. There is no equivalent address space cap or parent-death signal here.
A hung child may survive a killed controller. The helper attachment control
must establish whether tracing could hide a live child from its parent's wait.

Run `python3 tools/sandbox_probe.py` and `python3 tools/ipc_probe.py` on each
target. The sandbox report records paired results, including errno and external
checks for mutations and connections. The IPC report includes the Linux
maximum-size frame and measured kernel limits. An unavailable required probe
leaves the isolation result untested.
