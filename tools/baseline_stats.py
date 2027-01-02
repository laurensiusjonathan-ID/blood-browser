"""Pure validation, grouping, statistics and integrity checks for E00-S8.

Standard library only; no subprocesses, display or OS I/O. Every statistic is
computed strictly from valid raw samples via tools/stats.py (nearest-rank p95,
exact median). Slow valid runs are never dropped; invalid runs are kept in the
raw samples with explicit reasons and excluded from statistics. Fewer than 30
valid runs is always incomplete, never passed.
"""

import json
import math
import re
from collections import Counter

import frame_checks as fc
import stats

MIN_BASELINE_RUNS = 30
MIN_SETTLE_S = 30
MAX_REPLACEMENTS = 3
ALTERED_PIXEL = (3, 1, 0x00FFFFFF)
ALTERED_RGBA = bytes((0, 255, 255, 255))

EXPECTED_OS_CODE = {"linux": 1, "macos": 2}
EXPECTED_LAYERS = {"linux": 31, "macos": 41}

P95_METHOD = "nearest_rank: sorted[max(1, ceil(0.95 * n)) - 1] (tools/stats.py)"
MEDIAN_METHOD = "middle sample for odd n; mean of two middle samples for even n (tools/stats.py)"
OUTLIER_POLICY = "no_outliers_dropped: every valid run, including slow runs, stays in statistics"
CHILD_MEMORY_NOTE = (
    "wait4/GNU time %M reports max(parent_maxrss, waited_child_maxrss), "
    "not a simultaneous sum of headless + renderer"
)

ALLOWED_STDERR_PREFIXES = (
    "ui ",
    "libEGL warning: ",
    "Vulkan ",
    "vk_",
    "controller: ",
    "desktop: ",
    "headless: ",
)


def _nonneg_int(v):
    return type(v) is int and v >= 0


def _pos_int(v):
    return type(v) is int and v > 0


def _finite_nonneg(v):
    return type(v) in (int, float) and math.isfinite(v) and v >= 0


def _rect4(v):
    return isinstance(v, list) and len(v) == 4 and all(_nonneg_int(x) for x in v)


DESKTOP_EVENTS = {
    "ready": {
        "t_ms": _nonneg_int,
        "ready_us": _nonneg_int,
        "sandbox_us": _nonneg_int,
        "window_us": _nonneg_int,
        "render_us": _nonneg_int,
        "present_us": _nonneg_int,
        "w": _pos_int,
        "h": _pos_int,
        "width": _pos_int,
        "height": _pos_int,
        "rect": _rect4,
        "field_pt": _rect4,
        "scale_milli": _pos_int,
        "titlebar_milli": _nonneg_int,
        "focused": lambda v: type(v) is bool,
        "frame_sha": _nonneg_int,
        "sandbox": lambda v: v == "verified",
        "sandbox_os": _pos_int,
        "sandbox_layers": _pos_int,
        "sandbox_abi": _nonneg_int,
        "renderer_pid": _pos_int,
    },
    "first_char": {
        "t_ms": _nonneg_int,
        "t_us": _nonneg_int,
        "input_us": _nonneg_int,
        "len": _nonneg_int,
    },
    "close": {
        "t_ms": _nonneg_int,
        "reason": lambda v: v in ("closed", "quit", "display_lost", "renderer_lost"),
        "renderer_dispatched": _nonneg_int,
    },
}

PNG_EVENT_KEYS = {
    "t_ms": _nonneg_int,
    "total_us": _nonneg_int,
    "open_us": _nonneg_int,
    "render_us": _nonneg_int,
    "encode_us": _nonneg_int,
    "write_us": _nonneg_int,
    "width": _pos_int,
    "height": _pos_int,
    "frame_sha": _nonneg_int,
    "sandbox": lambda v: v == "verified",
    "sandbox_os": _pos_int,
    "sandbox_layers": _pos_int,
    "sandbox_abi": _nonneg_int,
    "renderer_pid": _pos_int,
    "renderer_dispatched": _nonneg_int,
}


def _parse_json_object(line):
    s = line.strip()
    if not s.startswith("{"):
        return None
    try:
        obj = json.loads(s)
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None


def parse_desktop_event(line):
    """Strict parser for desktop --baseline-probe stdout lines; rejects extra keys."""
    obj = _parse_json_object(line)
    if not obj:
        return None
    ev = obj.get("event")
    schema = DESKTOP_EVENTS.get(ev)
    if schema is None or set(obj) != ({"event"} | set(schema)):
        return None
    return obj if all(check(obj[k]) for k, check in schema.items()) else None


def parse_png_event(line):
    """Strict parser for headless --isolated stdout JSON line."""
    obj = _parse_json_object(line)
    if not obj or obj.get("event") != "png":
        return None
    if set(obj) != ({"event"} | set(PNG_EVENT_KEYS)):
        return None
    return obj if all(check(obj[k]) for k, check in PNG_EVENT_KEYS.items()) else None


def desktop_log_leaks(out_lines, err_lines, typed=""):
    """Return any unexpected stdout/stderr lines or typed-text leaks."""
    leaks = []
    for line in out_lines:
        if parse_desktop_event(line) is None:
            leaks.append(line)
    for line in err_lines:
        s = line.strip()
        if not s:
            continue
        if not s.startswith(ALLOWED_STDERR_PREFIXES):
            leaks.append(line)
        elif len(typed) > 1 and typed in line:
            leaks.append(line)
    return leaks


# ---------------------------------------------------------------------------
# Pure OS snapshot parsers (unit-tested independently of /proc or ps)


def parse_proc_status(text):
    """Parse integer fields from Linux /proc/<pid>/status; None on malformed/repeated."""
    want = ("PPid:", "Threads:", "NoNewPrivs:", "Seccomp:", "Seccomp_filters:")
    found = {}
    for line in text.splitlines():
        for key in want:
            if not line.startswith(key):
                continue
            name = key[:-1]
            if name in found:
                return None
            raw = line[len(key):].strip()
            if not raw.isdigit():
                return None
            found[name] = int(raw)
    return found


def parse_proc_io(text):
    """Parse key: int pairs from Linux /proc/<pid>/io."""
    found = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, raw = line.split(":", 1)
        val = raw.strip()
        if val.isdigit():
            found[key.strip()] = int(val)
    return found


def parse_smaps_rollup(text):
    """Return (pss_bytes, rss_bytes) from /proc/<pid>/smaps_rollup, or None."""
    pss_kb = rss_kb = None
    for line in text.splitlines():
        if line.startswith("Pss:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                pss_kb = int(parts[1])
        elif line.startswith("Rss:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                rss_kb = int(parts[1])
    if pss_kb is None or rss_kb is None:
        return None
    return pss_kb * 1024, rss_kb * 1024


def parse_proc_stat_fields(text, clk_tck):
    """Parse (state, ppid, pgid, utime_s, stime_s, cutime_s, cstime_s) from /proc/<pid>/stat."""
    rparen = text.rfind(")")
    if rparen < 0:
        return None
    tail = text[rparen + 2:].split()
    if len(tail) < 15:
        return None
    try:
        state = tail[0]
        ppid = int(tail[1])
        pgid = int(tail[2])
        utime = int(tail[11]) / clk_tck
        stime = int(tail[12]) / clk_tck
        cutime = int(tail[13]) / clk_tck
        cstime = int(tail[14]) / clk_tck
    except (ValueError, ZeroDivisionError):
        return None
    return state, ppid, pgid, utime, stime, cutime, cstime


def parse_macos_ps_time(text):
    """Parse BSD/macOS `ps -o time=` format ([DD-]HH:MM:SS or MM:SS.cc) to seconds."""
    s = text.strip()
    if not s:
        return None
    days = 0
    if "-" in s:
        d_part, s = s.split("-", 1)
        if not d_part.isdigit():
            return None
        days = int(d_part)
    parts = s.split(":")
    try:
        if len(parts) == 2:
            return days * 86400 + int(parts[0]) * 60 + float(parts[1])
        if len(parts) == 3:
            return days * 86400 + int(parts[0]) * 3600 + int(parts[1]) * 60 + float(parts[2])
    except ValueError:
        return None
    return None


def verify_linux_renderer_proc(
    renderer_status_text,
    desktop_status_text,
    desktop_pid,
    fds,
    io_text,
    expected_frame_bytes,
):
    """Judge Linux renderer confinement and IPC frame origin strictly from /proc."""
    reasons = []
    rstat = parse_proc_status(renderer_status_text or "")
    dstat = parse_proc_status(desktop_status_text or "")
    if rstat is None or dstat is None:
        return False, ["external_proc_status_unreadable"], {}
    required = ("PPid", "NoNewPrivs", "Seccomp", "Seccomp_filters")
    if any(k not in rstat for k in required) or "Seccomp_filters" not in dstat:
        return False, ["external_proc_status_missing_fields"], {"renderer": rstat, "desktop": dstat}
    if rstat["PPid"] != desktop_pid:
        reasons.append("renderer_not_child_of_desktop")
    if rstat["NoNewPrivs"] != 1:
        reasons.append("external_no_new_privs_inactive")
    if rstat["Seccomp"] != 2:
        reasons.append("external_seccomp_inactive")
    if rstat["Seccomp_filters"] <= dstat["Seccomp_filters"]:
        reasons.append("external_seccomp_not_added")
    if fds is None or sorted(fds) != ["0", "1", "2"]:
        reasons.append("external_extra_fds")
    io_map = parse_proc_io(io_text or "")
    min_wchar = 52 + 40 + 16 + expected_frame_bytes
    wchar = io_map.get("wchar")
    if wchar is None or wchar < min_wchar:
        reasons.append("frame_not_from_isolated_child")
    evidence = {
        "method": "linux_proc_status_fd_io",
        "ppid": rstat["PPid"],
        "no_new_privs": rstat["NoNewPrivs"],
        "seccomp": rstat["Seccomp"],
        "renderer_seccomp_filters": rstat["Seccomp_filters"],
        "desktop_seccomp_filters": dstat["Seccomp_filters"],
        "fds": sorted(fds) if fds is not None else None,
        "wchar": wchar,
        "min_expected_wchar": min_wchar,
    }
    return not reasons, reasons, evidence


_STRACE_RET_RE = re.compile(r"\)\s*=\s*(-?\d+)\b")


def reassemble_strace_by_pid(lines):
    """Group `strace -f` lines by PID, joining <unfinished ...> with resumed lines."""
    by_pid = {}
    pending = {}
    for raw in lines:
        s = raw.strip()
        if not s:
            continue
        pid_str, sep, rest = s.partition(" ")
        if not sep or not pid_str.isdigit():
            continue
        pid = int(pid_str)
        rest = rest.lstrip()
        if rest.endswith("<unfinished ...>"):
            pending[pid] = rest.removesuffix("<unfinished ...>")
            continue
        if rest.startswith("<... ") and " resumed>" in rest:
            prefix = pending.pop(pid, "")
            rest = prefix + rest.split(" resumed>", 1)[1]
        by_pid.setdefault(pid, []).append(rest)
    return by_pid


def verify_linux_png_strace(lines, expected_frame_bytes, expected_renderer_pid=None):
    """Verify from an external strace -f log that headless spawned a confined child,
    checked /proc/<child>/status and /proc/<child>/fd, and received the frame over fd 1."""
    by_pid = reassemble_strace_by_pid(lines)
    if len(by_pid) < 2:
        return False, ["no_renderer_child_traced"], {"pids_seen": sorted(by_pid)}

    root_pid = next(iter(by_pid))
    child_pids = [p for p in by_pid if p != root_pid]
    if expected_renderer_pid is not None:
        if expected_renderer_pid not in child_pids:
            return False, ["renderer_pid_not_in_trace"], {"root_pid": root_pid, "child_pids": child_pids}
        candidates = [expected_renderer_pid]
    else:
        candidates = child_pids

    def succeeded_index(calls, prefix):
        for idx, c in enumerate(calls):
            if c.startswith(prefix):
                m = _STRACE_RET_RE.search(c)
                if m and int(m.group(1)) == 0:
                    return idx
        return None

    best_evidence = {}
    for cpid in candidates:
        calls = by_pid[cpid]
        nnp_i = succeeded_index(calls, "prctl(PR_SET_NO_NEW_PRIVS, 1")
        ll_i = succeeded_index(calls, "landlock_restrict_self(")
        sc_i = succeeded_index(calls, "seccomp(")
        first_stdin_read = next(
            (i for i, c in enumerate(calls) if re.match(r"(?:read|readv|pread64|preadv|preadv2)\(0,", c)),
            None,
        )
        stdout_bytes_after_seccomp = 0
        if sc_i is not None:
            for c in calls[sc_i + 1:]:
                if re.match(r"writev?\(1,", c):
                    m = _STRACE_RET_RE.search(c)
                    if m and int(m.group(1)) > 0:
                        stdout_bytes_after_seccomp += int(m.group(1))

        parent_calls = by_pid[root_pid]
        checked_status = any(f'"/proc/{cpid}/status"' in c for c in parent_calls)
        checked_fd = any(f'"/proc/{cpid}/fd"' in c for c in parent_calls)

        reasons = []
        if nnp_i is None:
            reasons.append("external_no_new_privs_missing")
        if ll_i is None:
            reasons.append("external_landlock_missing")
        if sc_i is None:
            reasons.append("external_seccomp_missing")
        if sc_i is not None and first_stdin_read is not None and first_stdin_read < sc_i:
            reasons.append("stdin_read_before_confinement")
        if ll_i is not None and sc_i is not None and ll_i > sc_i:
            reasons.append("landlock_after_seccomp")
        if not checked_status or not checked_fd:
            reasons.append("controller_sandbox_check_skipped")
        min_bytes = 52 + 40 + 16 + expected_frame_bytes
        if stdout_bytes_after_seccomp < min_bytes:
            reasons.append("frame_not_from_isolated_child")
        best_evidence = {
            "method": "linux_strace_f_audit",
            "root_pid": root_pid,
            "renderer_pid": cpid,
            "no_new_privs_ok": nnp_i is not None,
            "landlock_ok": ll_i is not None,
            "seccomp_ok": sc_i is not None,
            "confined_before_stdin": sc_i is not None and (first_stdin_read is None or first_stdin_read > sc_i),
            "controller_checked_proc_status": checked_status,
            "controller_checked_proc_fd": checked_fd,
            "child_stdout_bytes_after_seccomp": stdout_bytes_after_seccomp,
            "min_expected_stdout_bytes": min_bytes,
        }
        if not reasons:
            return True, [], best_evidence
        return False, reasons, best_evidence
    return False, ["no_renderer_child_traced"], best_evidence


# ---------------------------------------------------------------------------
# Sample validation (E00-REQ-23) and statistics from raw samples only


def validate_sample(sample, kind, os_key, expected_sha, expected_size):
    """Validate one raw sample. Never rejects a run for being slow."""
    reasons = []
    if sample.get("exit_code") != 0:
        reasons.append("nonzero_exit")

    if sample.get("sandbox") != "verified":
        reasons.append(sample.get("sandbox_error") or "sandbox_inactive")
    if sample.get("sandbox_os") != EXPECTED_OS_CODE.get(os_key):
        reasons.append("sandbox_os_mismatch")
    if sample.get("sandbox_layers") != EXPECTED_LAYERS.get(os_key):
        reasons.append("sandbox_layers_mismatch")
    abi = sample.get("sandbox_abi")
    if os_key == "linux":
        if not (_nonneg_int(abi) and abi >= 1):
            reasons.append("sandbox_landlock_abi_invalid")
    elif os_key == "macos":
        if abi != 0:
            reasons.append("sandbox_abi_invalid")
    if not _pos_int(sample.get("renderer_pid")):
        reasons.append("missing_renderer_pid")

    ext = sample.get("external_sandbox") or {}
    if os_key == "linux":
        if ext.get("verified") is not True:
            reasons.extend(ext.get("reasons") or ["external_sandbox_unverified"])
    else:
        if kind.startswith("desktop_") and ext.get("child_of_desktop") is not True:
            reasons.append("renderer_not_child_of_desktop")

    if sample.get("pixels_matched") is not True or sample.get("mismatched_pixels", 1) != 0:
        reasons.append("pixel_mismatch")

    w, h = expected_size
    if sample.get("width") != w or sample.get("height") != h:
        reasons.append("frame_dimensions_mismatch")
    if sample.get("frame_sha") != expected_sha:
        reasons.append("frame_hash_mismatch")

    if kind.startswith("png_"):
        if sample.get("output_written") is not True:
            reasons.append("png_missing")
        if sample.get("decoded_png_sha") != expected_sha or sample.get("decoded_png_sha") != sample.get("frame_sha"):
            reasons.append("claimed_hash_mismatch")

    if sample.get("no_leftover_processes") is not True:
        reasons.append("leftover_processes")

    if kind == "desktop_startup":
        if sample.get("field_focused") is not True:
            reasons.append("field_not_focused")
        if sample.get("first_char_accepted") is not True:
            reasons.append("first_char_not_accepted")
        if sample.get("no_log_leaks") is not True:
            reasons.append("log_leak")
        if not _finite_nonneg(sample.get("startup_to_input_ms")):
            reasons.append("missing_startup_latency")
    elif kind == "desktop_memory":
        if sample.get("no_log_leaks") is not True:
            reasons.append("log_leak")
        if not _pos_int(sample.get("combined_memory_bytes")):
            reasons.append("missing_combined_memory")
        if not _pos_int(sample.get("combined_rss_bytes")):
            reasons.append("missing_combined_rss")
        if not (_pos_int(sample.get("process_count")) and sample["process_count"] >= 2):
            reasons.append("missing_child_in_process_count")
        if sample.get("all_processes_measured") is not True:
            reasons.append("process_memory_unreadable")
        if sample.get("renderer_in_memory_sum") is not True:
            reasons.append("renderer_missing_from_memory_sum")
        if not _finite_nonneg(sample.get("idle_cpu_s")):
            reasons.append("missing_idle_cpu")
        if not (_finite_nonneg(sample.get("idle_interval_s")) and sample.get("idle_interval_s", 0) > 0):
            reasons.append("missing_idle_interval")
    elif kind == "png_duration":
        if not _finite_nonneg(sample.get("duration_ms")):
            reasons.append("missing_duration")
    elif kind == "png_memory":
        if not _pos_int(sample.get("peak_rss_bytes")):
            reasons.append("missing_peak_rss")

    deduped = list(dict.fromkeys(reasons))
    return not deduped, deduped


def _summary_triplet(values, digits=3):
    if not values:
        return None, None, None, None
    r = (lambda x: round(x, digits)) if digits is not None else (lambda x: x)
    return r(stats.p95(values)), r(stats.median(values)), r(min(values)), r(max(values))


def summarize_series(raw_samples, kind, os_key, expected_sha, expected_size, settle_s=None):
    """Compute series statistics strictly from valid raw samples."""
    valid = []
    excluded_reasons = Counter()
    for s in raw_samples:
        ok, reasons = validate_sample(s, kind, os_key, expected_sha, expected_size)
        if ok:
            valid.append(s)
        else:
            for r in reasons:
                excluded_reasons[r] += 1

    valid_count = len(valid)
    complete = valid_count >= MIN_BASELINE_RUNS and (
        kind != "desktop_memory" or (settle_s is not None and settle_s >= MIN_SETTLE_S)
    )
    out = {
        "status": "complete" if complete else "incomplete",
        "complete": complete,
        "attempted_runs": len(raw_samples),
        "valid_runs": valid_count,
        "excluded_runs": len(raw_samples) - valid_count,
        "excluded_reasons": dict(sorted(excluded_reasons.items())),
        "p95_method": P95_METHOD,
        "median_method": MEDIAN_METHOD,
        "outlier_policy": OUTLIER_POLICY,
    }

    if kind == "desktop_startup":
        p95_s, med_s, min_s, max_s = _summary_triplet([s["startup_to_input_ms"] for s in valid])
        p95_r, med_r, _, _ = _summary_triplet([s["harness_ready_ms"] for s in valid if _finite_nonneg(s.get("harness_ready_ms"))])
        p95_ar, med_ar, _, _ = _summary_triplet([s["app_ready_ms"] for s in valid if _finite_nonneg(s.get("app_ready_ms"))])
        p95_af, med_af, _, _ = _summary_triplet([s["app_first_char_ms"] for s in valid if _finite_nonneg(s.get("app_first_char_ms"))])
        p95_it, med_it, _, _ = _summary_triplet([s["harness_input_tool_ms"] for s in valid if _finite_nonneg(s.get("harness_input_tool_ms"))])
        out.update(
            p95_startup_to_input_ms=p95_s,
            median_startup_to_input_ms=med_s,
            min_startup_to_input_ms=min_s,
            max_startup_to_input_ms=max_s,
            p95_harness_ready_ms=p95_r,
            median_harness_ready_ms=med_r,
            p95_app_ready_ms=p95_ar,
            median_app_ready_ms=med_ar,
            p95_app_first_char_ms=p95_af,
            median_app_first_char_ms=med_af,
            p95_harness_input_tool_ms=p95_it,
            median_harness_input_tool_ms=med_it,
        )
    elif kind == "desktop_memory":
        p95_m, med_m, min_m, max_m = _summary_triplet([s["combined_memory_bytes"] for s in valid], digits=None)
        p95_r, med_r, _, max_r = _summary_triplet([s["combined_rss_bytes"] for s in valid], digits=None)
        p95_c, med_c, _, max_c = _summary_triplet([s["idle_cpu_s"] for s in valid], digits=4)
        p95_cp, med_cp, _, _ = _summary_triplet([s["idle_cpu_pct"] for s in valid if _finite_nonneg(s.get("idle_cpu_pct"))], digits=3)
        _, med_iv, _, _ = _summary_triplet([s["idle_interval_s"] for s in valid], digits=3)
        _, med_pc, min_pc, max_pc = _summary_triplet([s["process_count"] for s in valid], digits=None)
        out.update(
            settle_s=settle_s,
            median_combined_memory_bytes=med_m,
            p95_combined_memory_bytes=p95_m,
            min_combined_memory_bytes=min_m,
            max_combined_memory_bytes=max_m,
            median_combined_rss_bytes=med_r,
            p95_combined_rss_bytes=p95_r,
            max_combined_rss_bytes=max_r,
            median_process_count=med_pc,
            min_process_count=min_pc,
            max_process_count=max_pc,
            median_idle_cpu_s=med_c,
            p95_idle_cpu_s=p95_c,
            max_idle_cpu_s=max_c,
            median_idle_cpu_pct=med_cp,
            p95_idle_cpu_pct=p95_cp,
            median_idle_interval_s=med_iv,
        )
    elif kind == "png_duration":
        p95_ms, med_ms, min_ms, max_ms = _summary_triplet([s["duration_ms"] for s in valid])
        out.update(
            p95_duration_ms=p95_ms,
            median_duration_ms=med_ms,
            min_duration_ms=min_ms,
            max_duration_ms=max_ms,
            p95_duration_s=round(p95_ms / 1000.0, 6) if p95_ms is not None else None,
            median_duration_s=round(med_ms / 1000.0, 6) if med_ms is not None else None,
            max_duration_s=round(max_ms / 1000.0, 6) if max_ms is not None else None,
        )
    elif kind == "png_memory":
        p95_b, med_b, min_b, max_b = _summary_triplet([s["peak_rss_bytes"] for s in valid], digits=None)
        out.update(
            p95_peak_rss_bytes=p95_b,
            median_peak_rss_bytes=med_b,
            min_peak_rss_bytes=min_b,
            max_peak_rss_bytes=max_b,
            child_accounting=CHILD_MEMORY_NOTE,
        )
    return out


def check_cross_mode_hashes(groups, expected_sha):
    """Ensure every valid run across desktop and PNG shares the exact same frame hash."""
    by_mode = {}
    for group in groups.values():
        mode = group["config"]["mode"]
        hashes = set()
        for series_samples in group["raw_samples"].values():
            for s in series_samples:
                if s.get("valid"):
                    hashes.add(s.get("frame_sha"))
        by_mode[mode] = sorted(hashes)
    problems = []
    for mode, hashes in by_mode.items():
        if not hashes:
            problems.append(f"{mode}: no valid runs with frame_sha")
        elif hashes != [expected_sha]:
            problems.append(f"{mode}: frame_sha {hashes} != expected {expected_sha}")
    if "desktop" in by_mode and "png" in by_mode:
        if by_mode["desktop"] != by_mode["png"]:
            problems.append(f"mode hash mismatch: desktop={by_mode['desktop']} png={by_mode['png']}")
    return not problems, by_mode, problems


def verify_frame_origin_grab(rgb, stride_px, rect, w, h, tol=0, convert=None):
    """Require the grabbed page rect to match the altered frame and differ from
    the reference at exactly ALTERED_PIXEL (3, 1) with the altered color."""
    ref_bytes = fc.expected_pattern_bytes(w, h)
    alt_bytes = fc.expected_pattern_bytes(w, h, [ALTERED_PIXEL])
    box = (rect[0], rect[1], rect[0] + rect[2], rect[1] + rect[3])
    cmp_alt = fc.compare_rect(rgb, stride_px, box, alt_bytes, tol=tol, convert=convert)
    cmp_ref = fc.compare_rect(rgb, stride_px, box, ref_bytes, tol=tol, convert=convert)
    ax, ay = rect[0] + ALTERED_PIXEL[0], rect[1] + ALTERED_PIXEL[1]
    exact_one_ref_diff = (
        cmp_ref["bad_count"] == 1
        and len(cmp_ref["bad"]) == 1
        and cmp_ref["bad"][0]["x"] == ax
        and cmp_ref["bad"][0]["y"] == ay
    )
    ok = cmp_alt["matches"] and exact_one_ref_diff
    return ok, {
        "matches_altered": cmp_alt["matches"],
        "altered_mismatches": cmp_alt["bad_count"],
        "ref_diff_count": cmp_ref["bad_count"],
        "ref_diff_sample": cmp_ref["bad"][:3],
        "expected_altered_xy": [ax, ay],
    }


def verify_frame_origin_png_bytes(rgba, w, h):
    """Require decoded PNG RGBA bytes to differ from reference at only (3, 1) with cyan."""
    ref_bytes = fc.expected_pattern_bytes(w, h)
    alt_bytes = fc.expected_pattern_bytes(w, h, [ALTERED_PIXEL])
    diffs = [
        ((i // 4) % w, (i // 4) // w)
        for i in range(0, min(len(rgba), len(ref_bytes)), 4)
        if rgba[i:i + 4] != ref_bytes[i:i + 4]
    ]
    ax, ay = ALTERED_PIXEL[0], ALTERED_PIXEL[1]
    at = (ay * w + ax) * 4
    color_ok = len(rgba) == len(alt_bytes) and rgba[at:at + 4] == ALTERED_RGBA
    ok = rgba == alt_bytes and diffs == [(ax, ay)] and color_ok
    return ok, {
        "matches_altered": rgba == alt_bytes,
        "ref_diff_count": len(diffs),
        "ref_diff_positions": diffs[:5],
        "altered_pixel_rgba": list(rgba[at:at + 4]) if at + 4 <= len(rgba) else None,
        "altered_sha": fc.fnv1a64(alt_bytes),
        "decoded_sha": fc.fnv1a64(rgba),
    }


def verify_report_stats(report):
    """Recompute every statistic strictly from raw_samples and report any mismatch.

    Catches tampered statistics, dropped/replaced runs, bad attempt numbering,
    excess excluded attempts, invalid samples counted as valid, <30 valid runs
    or overrides/single-mode claiming complete/passed, hash disagreements, and
    dirty trees claiming baseline eligibility.
    """
    problems = []
    os_key = report.get("platform", {}).get("os", "")
    if os_key == "darwin":
        os_key = "macos"
    frame = report.get("frame") or {}
    expected_w = frame.get("width")
    expected_h = frame.get("height")
    expected_sha = frame.get("expected_sha")
    if not (_pos_int(expected_w) and _pos_int(expected_h) and _nonneg_int(expected_sha)):
        return ["report missing frame dimensions or expected_sha"]
    recomputed_sha = fc.fnv1a64(fc.expected_pattern_bytes(expected_w, expected_h))
    if expected_sha != recomputed_sha:
        problems.append(f"expected_sha {expected_sha} != reference pattern hash {recomputed_sha}")

    groups = report.get("groups") or {}
    if not groups:
        if report.get("baseline_status") == "complete" or report.get("outcome") == "passed":
            problems.append("report has no groups")
        return problems

    all_complete = True
    total_excluded = 0
    for gname, group in groups.items():
        cfg = group.get("config") or {}
        mode = cfg.get("mode")
        raw = group.get("raw_samples") or {}
        reported_stats = group.get("statistics") or {}
        settle_s = cfg.get("settle_s")
        series_map = (
            (("startup", "desktop_startup"), ("memory", "desktop_memory"))
            if mode == "desktop"
            else (("duration", "png_duration"), ("memory", "png_memory"))
        )
        group_complete = True
        for key, kind in series_map:
            samples = raw.get(key)
            rep = reported_stats.get(key)
            if samples is None or rep is None:
                problems.append(f"{gname}.{key}: missing raw_samples or statistics")
                group_complete = False
                continue
            attempts = [s.get("attempt") for s in samples]
            if attempts != list(range(len(samples))):
                problems.append(f"{gname}.{key}: attempt sequence {attempts} != 0..{len(samples) - 1}")
            for idx, s in enumerate(samples):
                ok, reasons = validate_sample(s, kind, os_key, expected_sha, (expected_w, expected_h))
                if bool(s.get("valid")) != ok:
                    problems.append(
                        f"{gname}.{key}[{idx}]: valid={s.get('valid')} disagrees with raw validation ({ok}, {reasons})"
                    )
            recomputed = summarize_series(samples, kind, os_key, expected_sha, (expected_w, expected_h), settle_s=settle_s)
            total_excluded += recomputed["excluded_runs"]
            if not recomputed["complete"]:
                group_complete = False
            for field, want in recomputed.items():
                got = rep.get(field)
                if isinstance(want, float) and isinstance(got, (int, float)):
                    if not math.isclose(got, want, rel_tol=0.0, abs_tol=1e-6):
                        problems.append(f"{gname}.{key}.{field}: reported {got} != recomputed {want}")
                elif got != want:
                    problems.append(f"{gname}.{key}.{field}: reported {got!r} != recomputed {want!r}")
        if group.get("status") != ("complete" if group_complete else "incomplete"):
            problems.append(f"{gname}.status: reported {group.get('status')!r} != expected {'complete' if group_complete else 'incomplete'!r}")
        if not group_complete:
            all_complete = False

    if total_excluded > MAX_REPLACEMENTS:
        problems.append(f"total excluded runs {total_excluded} exceeds MAX_REPLACEMENTS ({MAX_REPLACEMENTS})")

    hash_ok, by_mode, hash_problems = check_cross_mode_hashes(groups, expected_sha)
    non_empty_modes = {m: hs for m, hs in by_mode.items() if hs}
    for mode, hashes in non_empty_modes.items():
        if hashes != [expected_sha]:
            problems.append(f"{mode}: frame_sha {hashes} != expected {expected_sha}")
    if "desktop" in non_empty_modes and "png" in non_empty_modes:
        if non_empty_modes["desktop"] != non_empty_modes["png"]:
            problems.append(
                f"mode hash mismatch: desktop={non_empty_modes['desktop']} png={non_empty_modes['png']}"
            )

    provenance = report.get("provenance") or {}
    eligible = (not provenance.get("git_dirty", True)) and bool(provenance.get("pin_valid"))
    requested = report.get("requested") or {}
    has_overrides = bool(requested.get("overrides"))
    req_modes = set(requested.get("modes") or [])
    group_modes = {g.get("config", {}).get("mode") for g in groups.values()}
    full_scope = (not has_overrides) and req_modes == {"desktop", "png"} and group_modes == {"desktop", "png"}
    cases_by_id = {c.get("id"): c.get("outcome") for c in (report.get("cases") or []) if isinstance(c, dict)}
    origin_ok = (
        cases_by_id.get("frame-origin-desktop") == "passed"
        and cases_by_id.get("frame-origin-png") == "passed"
    )

    for label, active, req_msg in (
        ("baseline_status", report.get("baseline_status") == "complete", "incomplete group(s)"),
        ("outcome", report.get("outcome") == "passed", "fewer than 30 valid runs or short settle"),
    ):
        if not active:
            continue
        verb = "claims complete" if label == "baseline_status" else "claims passed"
        if not all_complete:
            problems.append(f"{label} {verb} with {req_msg}")
        if not eligible:
            problems.append(f"{label} {verb} on dirty tree or missing pin")
        if not full_scope:
            problems.append(f"{label} {verb} with binary overrides or missing mode")
        if not origin_ok:
            problems.append(f"{label} {verb} without passing frame-origin checks")
        if not hash_ok:
            problems.extend(hash_problems)
    return list(dict.fromkeys(problems))
