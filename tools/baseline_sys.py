"""OS-level provenance, process tree, memory, CPU and external sandbox inspection (E00-S8).

Linux reads /proc directly (status, fd, io, smaps_rollup, stat) and uses
`strace -f` for the PNG isolated-child audit. macOS uses `ps` and `sysctl`
(written from Apple/BSD docs, untested locally; verified on macos-15 CI).
"""

import os
import platform
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path

import baseline_stats as bs
import common
import frame_checks as fc
import png_system
import pngread
import window_probe


def _read_text(path):
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _run_text(argv, timeout=10):
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
        return r.returncode, r.stdout
    except (OSError, subprocess.SubprocessError):
        return -1, ""


def git_dirty(root=None):
    """True when the worktree has uncommitted or untracked non-ignored files, or git fails."""
    rc, out = _run_text(["git", "-C", str(root or common.ROOT), "status", "--porcelain"], timeout=15)
    return rc != 0 or bool(out.strip())


def pin_status():
    """Check toolchain/blood.json and installed compiler version."""
    try:
        pin = common.load_pin()
        compiler = common.compiler_path()
        rc, out = _run_text([str(compiler), "--version"], timeout=15)
        ok = rc == 0 and pin["version"] in out
        return ok, pin["version"]
    except (SystemExit, OSError, KeyError, ValueError):
        return False, "missing"


def cpu_description(os_key):
    cores = os.cpu_count() or 0
    model = "unknown"
    if os_key == "linux":
        text = _read_text("/proc/cpuinfo") or ""
        for line in text.splitlines():
            if line.startswith("model name"):
                model = line.split(":", 1)[1].strip()
                break
    else:
        rc, out = _run_text(["sysctl", "-n", "machdep.cpu.brand_string"])
        if rc == 0 and out.strip():
            model = out.strip()
    return f"{model} ({cores} logical CPUs)"


def total_memory_bytes(os_key):
    if os_key == "linux":
        text = _read_text("/proc/meminfo") or ""
        for line in text.splitlines():
            if line.startswith("MemTotal:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    return int(parts[1]) * 1024
        return None
    rc, out = _run_text(["sysctl", "-n", "hw.memsize"])
    return int(out.strip()) if rc == 0 and out.strip().isdigit() else None


def os_version_description(os_key):
    if os_key == "linux":
        pretty = ""
        text = _read_text("/etc/os-release") or ""
        for line in text.splitlines():
            if line.startswith("PRETTY_NAME="):
                pretty = line.split("=", 1)[1].strip().strip('"')
                break
        kernel = platform.release()
        return f"{pretty} (kernel {kernel})" if pretty else kernel
    return f"macOS {platform.mac_ver()[0]} ({platform.release()})"


def collect_host_info(os_key):
    dirty = git_dirty()
    pin_ok, pin_ver = pin_status()
    is_ci = os.environ.get("GITHUB_ACTIONS") == "true"
    device_class = "ci_runner_not_reference_device" if is_ci else "local_host_not_reference_device"
    return {
        "os": os_key,
        "os_version": os_version_description(os_key),
        "arch": platform.machine(),
        "cpu": cpu_description(os_key),
        "memory_bytes": total_memory_bytes(os_key),
        "revision": common.git_revision(),
        "git_dirty": dirty,
        "pin_valid": pin_ok,
        "pin_version": pin_ver,
        "baseline_eligible": (not dirty) and pin_ok,
        "device_class": device_class,
        "device_note": "CI/local machine is not the OQ-1 reference device (owner decision pending)",
        "frame_kind": "synthetic frame, not product thresholds",
        "thresholds": "none (no pass/fail performance thresholds in E00-S8)",
    }


# ---------------------------------------------------------------------------
# Process tree discovery, memory and CPU sampling


def _linux_pid_graph():
    """Return (ppid_of, pgid_of, state_of) from /proc/*/stat."""
    ppid_of, pgid_of, state_of = {}, {}, {}
    clk = os.sysconf("SC_CLK_TCK")
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        text = _read_text(entry / "stat")
        if not text:
            continue
        parsed = bs.parse_proc_stat_fields(text, clk)
        if not parsed:
            continue
        state, ppid, pgid, *_ = parsed
        ppid_of[pid] = ppid
        pgid_of[pid] = pgid
        state_of[pid] = state
    return ppid_of, pgid_of, state_of


def _macos_pid_graph():
    """Return (ppid_of, pgid_of, state_of) from `ps`."""
    ppid_of, pgid_of, state_of = {}, {}, {}
    rc, out = _run_text(["ps", "-axo", "pid=,ppid=,pgid=,stat="])
    if rc != 0:
        return ppid_of, pgid_of, state_of
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4 or not (parts[0].isdigit() and parts[1].isdigit() and parts[2].isdigit()):
            continue
        pid, ppid, pgid, state = int(parts[0]), int(parts[1]), int(parts[2]), parts[3]
        ppid_of[pid] = ppid
        pgid_of[pid] = pgid
        state_of[pid] = state
    return ppid_of, pgid_of, state_of


def discover_run_pids(root_pid, mark, os_key):
    """Discover ALL live processes belonging to a run: root, descendants, pgid, and RUN_MARK."""
    ppid_of, pgid_of, state_of = _linux_pid_graph() if os_key == "linux" else _macos_pid_graph()
    children_map = {}
    for pid, ppid in ppid_of.items():
        children_map.setdefault(ppid, set()).add(pid)

    direct_children = {
        pid for pid in children_map.get(root_pid, set())
        if not state_of.get(pid, "").startswith("Z")
    }
    found = set()
    if root_pid in ppid_of and not state_of.get(root_pid, "").startswith("Z"):
        found.add(root_pid)
    queue = list(found)
    while queue:
        cur = queue.pop()
        for child in children_map.get(cur, ()):
            if child not in found and not state_of.get(child, "").startswith("Z"):
                found.add(child)
                queue.append(child)
    for pid, pgid in pgid_of.items():
        if pgid == root_pid and not state_of.get(pid, "").startswith("Z"):
            found.add(pid)
    if mark:
        try:
            for pid in window_probe.processes_with_mark(mark):
                if not state_of.get(pid, "").startswith("Z"):
                    found.add(pid)
        except (OSError, subprocess.SubprocessError):
            pass
    return sorted(found), direct_children


def live_processes_of(paths):
    """Pids of live processes whose command starts with one of the given
    absolute binary paths, followed by a space or the end of the line.

    Zombies never count. Returns None when `ps` fails. The isolated PNG
    renderer starts with an empty environment, so an environment mark cannot
    find it; the command line is the only trace left outside the app.
    """
    rc, out = _run_text(["ps", "-axo", "pid=,stat=,command="])
    if rc != 0:
        return None
    wanted = [str(p) for p in paths]
    found = []
    for line in out.splitlines():
        parts = line.split(None, 2)
        if len(parts) < 3 or not parts[0].isdigit():
            continue
        pid, state, command = int(parts[0]), parts[1], parts[2]
        if state.startswith("Z"):
            continue
        if any(command == w or command.startswith(w + " ") for w in wanted):
            found.append(pid)
    return found


def stop_processes_of(path, keep=()):
    """Send SIGKILL only to live processes whose command matches `path` exactly,
    and never to a pid in `keep`: those were already running before the run
    started and may belong to another session. `keep=None` means the caller
    never learned which processes were there before (the first `ps` failed),
    so it returns [] immediately, before any scan or signal.
    """
    if keep is None:
        return []
    pids = [pid for pid in live_processes_of([path]) or [] if pid not in keep]
    for pid in pids:
        try:
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    if pids:
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            remaining = [pid for pid in live_processes_of([path]) or [] if pid not in keep]
            if not remaining:
                break
            time.sleep(0.05)
    return pids


def new_processes_of(paths, before):
    """Pids from a fresh `live_processes_of` scan that were not in `before`.

    None when the scan fails or `before` itself was None: the caller must then
    treat the run as invalid and must not signal anything.
    """
    if before is None:
        return None
    current = live_processes_of(paths)
    if current is None:
        return None
    return [pid for pid in current if pid not in before]


def verify_desktop_renderer_external(desktop_pid, renderer_pid, expected_frame_bytes, os_key):
    """Independently verify renderer confinement and frame delivery from outside."""
    all_pids, direct_children = discover_run_pids(desktop_pid, None, os_key)
    is_child = renderer_pid in direct_children
    if os_key != "linux":
        return {
            "verified": is_child,
            "child_of_desktop": is_child,
            "reasons": [] if is_child else ["renderer_not_child_of_desktop"],
            "method": "macos_controller_sandbox_check_plus_ps_tree",
            "live_pids": all_pids,
        }
    r_status = _read_text(f"/proc/{renderer_pid}/status")
    d_status = _read_text(f"/proc/{desktop_pid}/status")
    try:
        fds = sorted(p.name for p in Path(f"/proc/{renderer_pid}/fd").iterdir())
    except OSError:
        fds = None
    io_text = _read_text(f"/proc/{renderer_pid}/io")
    ok, reasons, evidence = bs.verify_linux_renderer_proc(
        r_status, d_status, desktop_pid, fds, io_text, expected_frame_bytes
    )
    if not is_child and "renderer_not_child_of_desktop" not in reasons:
        reasons.insert(0, "renderer_not_child_of_desktop")
        ok = False
    evidence["verified"] = ok
    evidence["child_of_desktop"] = is_child
    evidence["reasons"] = reasons
    evidence["live_pids"] = all_pids
    return evidence


def measure_tree_memory(desktop_pid, renderer_pid, mark, os_key):
    """Measure combined memory across ALL live processes of the run."""
    all_pids, _ = discover_run_pids(desktop_pid, mark, os_key)
    procs = []
    all_ok = bool(all_pids)
    if os_key == "linux":
        for pid in all_pids:
            smaps = _read_text(f"/proc/{pid}/smaps_rollup")
            parsed = bs.parse_smaps_rollup(smaps or "")
            if parsed is None:
                if Path(f"/proc/{pid}").exists():
                    all_ok = False
                continue
            pss, rss = parsed
            comm = (_read_text(f"/proc/{pid}/comm") or "").strip()
            role = "desktop" if pid == desktop_pid else ("renderer" if pid == renderer_pid else "helper")
            procs.append({"pid": pid, "role": role, "comm": comm, "pss_bytes": pss, "rss_bytes": rss})
        measured_pids = {p["pid"] for p in procs}
        combined_pss = sum(p["pss_bytes"] for p in procs)
        combined_rss = sum(p["rss_bytes"] for p in procs)
        return {
            "memory_method": "linux_proc_smaps_rollup_pss_sum",
            "combined_memory_bytes": combined_pss,
            "combined_pss_bytes": combined_pss,
            "combined_rss_bytes": combined_rss,
            "process_count": len(procs),
            "all_processes_measured": all_ok and desktop_pid in measured_pids,
            "renderer_in_memory_sum": renderer_pid in measured_pids,
            "processes": procs,
        }

    if not all_pids:
        return {
            "memory_method": "macos_ps_rss_sum",
            "combined_memory_bytes": 0,
            "combined_pss_bytes": None,
            "combined_rss_bytes": 0,
            "process_count": 0,
            "all_processes_measured": False,
            "renderer_in_memory_sum": False,
            "processes": [],
        }
    pid_arg = ",".join(str(p) for p in all_pids)
    rc, out = _run_text(["ps", "-p", pid_arg, "-o", "pid=,rss=,comm="])
    if rc != 0:
        all_ok = False
    for line in out.splitlines():
        parts = line.split(None, 2)
        if len(parts) < 3 or not (parts[0].isdigit() and parts[1].isdigit()):
            continue
        pid = int(parts[0])
        rss = int(parts[1]) * 1024
        comm = Path(parts[2].strip()).name
        role = "desktop" if pid == desktop_pid else ("renderer" if pid == renderer_pid else "helper")
        procs.append({"pid": pid, "role": role, "comm": comm, "pss_bytes": None, "rss_bytes": rss})
    measured_pids = {p["pid"] for p in procs}
    combined_rss = sum(p["rss_bytes"] for p in procs)
    return {
        "memory_method": "macos_ps_rss_sum",
        "combined_memory_bytes": combined_rss,
        "combined_pss_bytes": None,
        "combined_rss_bytes": combined_rss,
        "process_count": len(procs),
        "all_processes_measured": all_ok and set(all_pids).issubset(measured_pids),
        "renderer_in_memory_sum": renderer_pid in measured_pids,
        "processes": procs,
    }


def _pid_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def snapshot_tree_cpu(desktop_pid, mark, os_key):
    """Total CPU seconds across all processes of the run, or None when unmeasurable."""
    method = "linux_proc_stat_utime_stime_sum" if os_key == "linux" else "macos_ps_cputime_sum"
    all_pids, _ = discover_run_pids(desktop_pid, mark, os_key)
    if not all_pids:
        return None, method
    if os_key == "linux":
        clk = os.sysconf("SC_CLK_TCK")
        total = 0.0
        measured = 0
        for pid in all_pids:
            text = _read_text(f"/proc/{pid}/stat")
            if text is None:
                if _pid_alive(pid):
                    return None, method
                continue
            parsed = bs.parse_proc_stat_fields(text, clk)
            if not parsed:
                return None, method
            _, _, _, utime, stime, cutime, cstime = parsed
            total += utime + stime + (cutime + cstime if pid == desktop_pid else 0.0)
            measured += 1
        return (total if measured > 0 else None), method

    pid_arg = ",".join(str(p) for p in all_pids)
    rc, out = _run_text(["ps", "-p", pid_arg, "-o", "pid=,time="])
    if rc != 0:
        return None, method
    total = 0.0
    seen = set()
    for line in out.splitlines():
        if not line.strip():
            continue
        parts = line.split()
        if len(parts) < 2 or not parts[0].isdigit():
            return None, method
        val = bs.parse_macos_ps_time(parts[1])
        if val is None:
            return None, method
        seen.add(int(parts[0]))
        total += val
    if not seen:
        return None, method
    for pid in all_pids:
        if pid not in seen and _pid_alive(pid):
            return None, method
    return total, method


def audit_png_linux(headless_bin, renderer_bin, width, height, expected_bytes, expected_sha, env):
    """External Linux strace -f audit proving isolated child confinement and frame origin."""
    tracer = shutil.which("strace")
    if not tracer:
        return {"available": False, "verified": None, "reasons": ["strace_missing"]}
    with tempfile.TemporaryDirectory(prefix="baseline-audit-") as tmp:
        out_png = Path(tmp) / "audit.png"
        trace_path = Path(tmp) / "audit.trace"
        argv = [
            tracer, "-f", "-s", "256", "-o", str(trace_path),
            "-e", "trace=execve,prctl,landlock_restrict_self,seccomp,read,readv,pread64,write,writev,openat,openat2,newfstatat,close,clone,clone3,fork,vfork",
            "--", str(headless_bin), "--isolated", "--output", str(out_png),
            "--width", str(width), "--height", str(height), "--renderer", str(renderer_bin),
        ]
        try:
            code, out, err, _, _ = png_system.run_once(argv, env, timeout=png_system.TOOL_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            return {"available": True, "verified": False, "reasons": ["audit_timeout"]}
        lines = trace_path.read_text(encoding="utf-8", errors="replace").splitlines() if trace_path.is_file() else []
        out_lines = [l for l in out.decode("utf-8", "replace").splitlines() if l.strip()]
        ev = bs.parse_png_event(out_lines[0]) if len(out_lines) == 1 else None
        expected_rpid = ev["renderer_pid"] if ev else None
        ok, reasons, evidence = bs.verify_linux_png_strace(lines, width * height * 4, expected_rpid)
        if code != 0:
            reasons.append("audit_nonzero_exit")
            ok = False
        if ev is None:
            reasons.append("audit_bad_json")
            ok = False
        if not out_png.is_file():
            reasons.append("audit_png_missing")
            ok = False
        else:
            try:
                dw, dh, rows = pngread.decode_file(out_png)
                rgba = bytes(c for row in rows for px in row for c in px)
                if (dw, dh) != (width, height) or rgba != expected_bytes:
                    reasons.append("audit_pixel_mismatch")
                    ok = False
                if fc.fnv1a64(rgba) != expected_sha:
                    reasons.append("audit_hash_mismatch")
                    ok = False
            except pngread.PngError:
                reasons.append("audit_png_decode_failed")
                ok = False
        evidence.update(
            available=True,
            verified=ok,
            reasons=list(dict.fromkeys(reasons)),
            exit_code=code,
            stderr_lines=len(err.splitlines()),
        )
        return evidence
