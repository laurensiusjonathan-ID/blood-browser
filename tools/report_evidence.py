"""Evidence extraction, PNG stats verification, and Markdown summary (E00-S9).

Pure helpers for tools/platform_report.py. Standard library only, no network,
no subprocesses. Reuses tools/png_probe.py stats helpers for PNG recomputation
and presents S8 numbers that tools/baseline_stats.py already verified.
"""

import math

import png_probe

REFERENCE_DEVICE_NOTE = (
    "CI runners are not the OQ-1 reference device (owner decision pending); "
    "these numbers are synthetic baseline observations, not product release thresholds."
)
REQUIRED_PNG_CONFIGS = ("no_display", "no_gpu_driver")


def _float_close(a, b, tol=1e-9):
    if a is None or b is None:
        return a is b
    if isinstance(a, bool) or isinstance(b, bool):
        return False
    if not isinstance(a, (int, float)) or not isinstance(b, (int, float)):
        return False
    if not (math.isfinite(a) and math.isfinite(b)):
        return False
    return math.isclose(float(a), float(b), rel_tol=0.0, abs_tol=tol)


def verify_png_report_stats(report):
    """Recompute PNG probe duration/memory stats from raw runs and check completeness."""
    problems = []
    configs = report.get("configurations")
    passed = report.get("outcome") == "passed"
    if not isinstance(configs, dict):
        if passed:
            return ["png report missing configurations dict"]
        return []

    if passed:
        for req_cfg in REQUIRED_PNG_CONFIGS:
            if req_cfg not in configs:
                problems.append(f"png report missing configuration: {req_cfg}")

    cases_by_id = {
        c.get("id"): c
        for c in (report.get("cases") or [])
        if isinstance(c, dict) and isinstance(c.get("id"), str)
    }

    for cname, cfg in configs.items():
        if not isinstance(cfg, dict):
            problems.append(f"configurations.{cname}: not an object")
            continue
        dur_runs = cfg.get("duration_runs")
        alpha_runs = cfg.get("alpha_runs")
        mem_runs = cfg.get("memory_runs")
        rep_stats = cfg.get("stats")
        if not isinstance(dur_runs, list) or not isinstance(mem_runs, list) or not isinstance(rep_stats, dict):
            problems.append(f"configurations.{cname}: missing duration_runs, memory_runs or stats")
            continue
        if any(not isinstance(s, dict) or "duration_s" not in s for s in dur_runs):
            problems.append(f"configurations.{cname}: malformed duration_runs entry")
            continue
        if any(not isinstance(s, dict) or "peak_rss_bytes" not in s for s in mem_runs):
            problems.append(f"configurations.{cname}: malformed memory_runs entry")
            continue
        if passed:
            if not isinstance(alpha_runs, list) or not alpha_runs:
                problems.append(f"configurations.{cname}: missing or empty alpha_runs")
            if not dur_runs:
                problems.append(f"configurations.{cname}: empty duration_runs")
            if not mem_runs:
                problems.append(f"configurations.{cname}: empty memory_runs")
            for series_name, runs in (("duration_runs", dur_runs), ("alpha_runs", alpha_runs or []), ("memory_runs", mem_runs)):
                if any(not isinstance(s, dict) or s.get("matched") is not True for s in runs):
                    problems.append(f"configurations.{cname}.{series_name}: contains unmatched run(s)")

        want_dur = png_probe.summarize(dur_runs)
        want_mem = png_probe.memory_summary(
            mem_runs,
            rep_stats.get("floor_peak_rss_bytes"),
            rep_stats.get("memory_method"),
        )
        want = {**want_dur, **want_mem}
        for key, expected in want.items():
            got = rep_stats.get(key)
            if isinstance(expected, float) or isinstance(got, float):
                if not _float_close(got, expected, tol=1e-9):
                    problems.append(f"configurations.{cname}.stats.{key}: reported {got!r} != recomputed {expected!r}")
            elif got != expected:
                problems.append(f"configurations.{cname}.stats.{key}: reported {got!r} != recomputed {expected!r}")

        perf_case = cases_by_id.get(f"perf-{cname}")
        if perf_case and isinstance(perf_case.get("observed"), dict):
            obs = perf_case["observed"]
            for key in ("p95_duration_s", "max_duration_s", "p95_peak_rss_bytes", "max_peak_rss_bytes"):
                if key in obs:
                    expected = want[key]
                    got = obs[key]
                    if isinstance(expected, float) or isinstance(got, float):
                        if not _float_close(got, expected, tol=1e-9):
                            problems.append(f"cases.perf-{cname}.{key}: reported {got!r} != recomputed {expected!r}")
                    elif got != expected:
                        problems.append(f"cases.perf-{cname}.{key}: reported {got!r} != recomputed {expected!r}")
    return problems


def _extract_pattern_evidence(report):
    if report is None:
        return {"available": False, "outcome": None, "cases": []}
    rows = []
    for c in report.get("cases") or []:
        rows.append({
            "id": c.get("id"),
            "requirement": c.get("requirement"),
            "outcome": c.get("outcome"),
            "exit_status": c.get("exit_status"),
            "matched": c.get("outcome") == "passed",
        })
    return {"available": True, "outcome": report.get("outcome"), "cases": rows}


def extract_frame_evidence(report):
    if report is None:
        return {
            "available": False,
            "source": "frame.json",
            "outcome": None,
            "compared_case_count": 0,
            "total_compared_pixels": None,
            "total_mismatched_pixels": None,
            "max_diff": None,
            "tolerances": [],
            "all_pixel_cases_matched": False,
            "reference_comparisons": [],
        }
    total_px = 0
    total_bad = 0
    max_diffs = []
    tolerances = set()
    compared_count = 0
    all_matched = True
    ref_rows = []
    for c in report.get("cases") or []:
        obs = c.get("observed")
        if not isinstance(obs, dict) or "compared_pixels" not in obs:
            continue
        compared_count += 1
        px = obs.get("compared_pixels")
        bad = obs.get("mismatched_pixels")
        md = obs.get("max_diff")
        tol = obs.get("tolerance")
        if type(px) is int:
            total_px += px
        if type(bad) is int:
            total_bad += bad
        if type(md) is int:
            max_diffs.append(md)
        if type(tol) is int:
            tolerances.add(tol)
        case_ok = c.get("outcome") == "passed" and bad == 0 and obs.get("sha_matches") is True
        if not case_ok:
            all_matched = False
        cid = c.get("id", "")
        req = str(c.get("requirement", ""))
        if "open_pattern" in cid or "alpha_" in cid or "E00-REQ-09" in req or c.get("outcome") != "passed":
            ref_rows.append({
                "id": cid,
                "requirement": c.get("requirement"),
                "outcome": c.get("outcome"),
                "expected_rect": obs.get("expected_rect"),
                "compared_pixels": px,
                "mismatched_pixels": bad,
                "max_diff": md,
                "tolerance": tol,
                "sha_matches": obs.get("sha_matches"),
                "profile": obs.get("profile"),
                "screen": obs.get("screen"),
            })
    return {
        "available": True,
        "source": "frame.json",
        "outcome": report.get("outcome"),
        "compared_case_count": compared_count,
        "total_compared_pixels": total_px if compared_count else None,
        "total_mismatched_pixels": total_bad if compared_count else None,
        "max_diff": max(max_diffs) if max_diffs else None,
        "tolerances": sorted(tolerances),
        "all_pixel_cases_matched": compared_count > 0 and all_matched,
        "reference_comparisons": ref_rows,
    }


def _extract_window_evidence(report):
    if report is None:
        return {"available": False, "source": "window.json", "outcome": None, "cases": []}
    rows = []
    wanted = {"window_open", "window_reopen", "typed_characters_differ"}
    for c in report.get("cases") or []:
        cid = c.get("id")
        if cid not in wanted:
            continue
        obs = c.get("observed") if isinstance(c.get("observed"), dict) else {}
        neg = obs.get("negative_control") if isinstance(obs.get("negative_control"), dict) else {}
        rows.append({
            "id": cid,
            "requirement": c.get("requirement"),
            "outcome": c.get("outcome"),
            "field_changed_pixels": obs.get("field_changed_pixels"),
            "field_changed_column_band_px": obs.get("field_changed_column_band_px"),
            "typed_ink_columns": obs.get("typed_ink_columns"),
            "resized_ink_columns": obs.get("resized_ink_columns"),
            "redrawn": obs.get("redrawn"),
            "negative_control_caret_only": neg.get("caret_only"),
        })
    return {"available": True, "source": "window.json", "outcome": report.get("outcome"), "cases": rows}


def _extract_png_evidence(report):
    if report is None:
        return {
            "available": False,
            "source": "png.json",
            "outcome": None,
            "decode_compare_classification": None,
            "configurations": {},
        }
    cases_by_id = {c.get("id"): c for c in (report.get("cases") or []) if isinstance(c, dict)}
    decode_case = cases_by_id.get("decode-compare-classification")
    configs_out = {}
    for cname, cfg in (report.get("configurations") or {}).items():
        if not isinstance(cfg, dict):
            continue
        dur_runs = cfg.get("duration_runs") or []
        alpha_runs = cfg.get("alpha_runs") or []
        mem_runs = cfg.get("memory_runs") or []
        file_case = cases_by_id.get(f"probe-png-file-{cname}")
        configs_out[cname] = {
            "reference_stdout_matched": f"{sum(bool(s.get('matched')) for s in dur_runs)}/{len(dur_runs)}",
            "alpha_stdout_matched": f"{sum(bool(s.get('matched')) for s in alpha_runs)}/{len(alpha_runs)}",
            "memory_runs_matched": f"{sum(bool(s.get('matched')) for s in mem_runs)}/{len(mem_runs)}",
            "file_case_outcome": file_case.get("outcome") if file_case else None,
            "stats": dict(cfg.get("stats") or {}),
        }
    return {
        "available": True,
        "source": "png.json",
        "outcome": report.get("outcome"),
        "decode_compare_classification": (
            {"outcome": decode_case.get("outcome"), "observed": decode_case.get("observed")}
            if decode_case
            else None
        ),
        "configurations": configs_out,
    }


def extract_pixel_comparisons(valid_reports):
    """E00-REQ-30: native window and PNG comparisons against the S2 reference."""
    return {
        "requirement": "E00-REQ-30",
        "pattern": _extract_pattern_evidence(valid_reports.get("pattern")),
        "native_window": extract_frame_evidence(valid_reports.get("frame")),
        "window_probe": _extract_window_evidence(valid_reports.get("window")),
        "png": _extract_png_evidence(valid_reports.get("png")),
    }


def extract_access_decisions(valid_reports):
    """E00-REQ-31: expected and observed access decisions from sandbox and IPC."""
    sandbox = valid_reports.get("sandbox")
    ipc = valid_reports.get("ipc")

    if sandbox is None:
        sb_out = {"available": False, "source": "sandbox.json", "outcome": None, "summary": None, "decisions": []}
    else:
        cases = sandbox.get("cases") or []
        decisions = [
            {
                "id": c.get("id"),
                "requirement": c.get("requirement"),
                "expected": c.get("expected"),
                "observed": c.get("observed"),
                "mechanism": c.get("mechanism"),
                "errno": c.get("errno"),
                "outcome": c.get("outcome"),
            }
            for c in cases
        ]
        sb_out = {
            "available": True,
            "source": "sandbox.json",
            "outcome": sandbox.get("outcome"),
            "active_layers": sandbox.get("active_layers"),
            "landlock_abi": sandbox.get("landlock_abi"),
            "policy": sandbox.get("policy"),
            "verification": sandbox.get("verification"),
            "summary": {
                "total": len(cases),
                "passed": sum(c.get("outcome") == "passed" for c in cases),
                "failed": sum(c.get("outcome") == "failed" for c in cases),
                "untested": sum(c.get("outcome") == "untested" for c in cases),
                "not_applicable": sum(c.get("outcome") == "not_applicable" for c in cases),
                "denied_expected": sum(c.get("expected") == "denied" for c in cases),
                "denied_observed": sum(c.get("observed") == "denied" for c in cases),
                "allowed_expected": sum(c.get("expected") == "allowed" for c in cases),
                "allowed_observed": sum(c.get("observed") == "allowed" for c in cases),
            },
            "decisions": decisions,
        }

    if ipc is None:
        ipc_out = {"available": False, "source": "ipc.json", "outcome": None, "summary": None, "decisions": []}
    else:
        cases = ipc.get("cases") or []
        decisions = [
            {
                "id": c.get("id"),
                "requirement": c.get("requirement"),
                "expected": c.get("expected"),
                "observed": c.get("observed"),
                "outcome": c.get("outcome"),
                "privileged_effects": c.get("privileged_effects"),
            }
            for c in cases
        ]
        ipc_out = {
            "available": True,
            "source": "ipc.json",
            "outcome": ipc.get("outcome"),
            "sandbox_note": ipc.get("sandbox"),
            "summary": {
                "total": len(cases),
                "passed": sum(c.get("outcome") == "passed" for c in cases),
                "failed": sum(c.get("outcome") == "failed" for c in cases),
                "untested": sum(c.get("outcome") == "untested" for c in cases),
                "not_applicable": sum(c.get("outcome") == "not_applicable" for c in cases),
            },
            "decisions": decisions,
        }

    return {"requirement": "E00-REQ-31", "sandbox": sb_out, "ipc": ipc_out}


def _series_counts(stat):
    if not isinstance(stat, dict):
        return {
            "status": None,
            "complete": False,
            "attempted_runs": None,
            "valid_runs": None,
            "excluded_runs": None,
            "excluded_reasons": {},
        }
    return {
        "status": stat.get("status"),
        "complete": bool(stat.get("complete")),
        "attempted_runs": stat.get("attempted_runs"),
        "valid_runs": stat.get("valid_runs"),
        "excluded_runs": stat.get("excluded_runs"),
        "excluded_reasons": dict(stat.get("excluded_reasons") or {}),
    }


def extract_baseline_evidence(baseline_check, valid_report, target_os):
    """E00-REQ-32, 33, 34: S8 numbers with counts, exclusions, device and note."""
    if valid_report is None:
        return {
            "requirements": ["E00-REQ-32", "E00-REQ-33", "E00-REQ-34"],
            "available": False,
            "source": "baseline.json",
            "outcome": baseline_check.get("outcome"),
            "baseline_status": baseline_check.get("reason") or "unavailable",
            "smoke_mode": None,
            "stats_verified": baseline_check.get("stats_verified", False),
            "stats_problems": baseline_check.get("stats_problems", []),
            "reference_device_note": REFERENCE_DEVICE_NOTE,
            "device": None,
            "requested": None,
            "replacements": None,
            "methods": None,
            "metrics": {
                "startup_to_input": None,
                "desktop_memory": None,
                "png_cli_duration": None,
                "png_cli_peak_memory": None,
            },
        }

    prov = valid_report.get("provenance") or {}
    groups = valid_report.get("groups") or {}
    desk = groups.get(f"{target_os}_desktop") or {}
    png = groups.get(f"{target_os}_png") or {}
    d_stats = desk.get("statistics") or {}
    p_stats = png.get("statistics") or {}
    st = d_stats.get("startup")
    dm = d_stats.get("memory")
    pd = p_stats.get("duration")
    pm = p_stats.get("memory")

    startup_metric = None
    if isinstance(st, dict):
        startup_metric = {
            "requirement": "E00-REQ-32",
            "p95_startup_to_input_ms": st.get("p95_startup_to_input_ms"),
            "median_startup_to_input_ms": st.get("median_startup_to_input_ms"),
            "min_startup_to_input_ms": st.get("min_startup_to_input_ms"),
            "max_startup_to_input_ms": st.get("max_startup_to_input_ms"),
            **_series_counts(st),
        }

    desktop_mem_metric = None
    if isinstance(dm, dict):
        settle = dm.get("settle_s")
        meets_30s = (
            isinstance(settle, (int, float))
            and not isinstance(settle, bool)
            and math.isfinite(settle)
            and settle >= 30
        )
        desktop_mem_metric = {
            "requirement": "E00-REQ-33",
            "settle_s": settle,
            "meets_30s": meets_30s,
            "median_combined_memory_bytes": dm.get("median_combined_memory_bytes"),
            "p95_combined_memory_bytes": dm.get("p95_combined_memory_bytes"),
            "median_combined_rss_bytes": dm.get("median_combined_rss_bytes"),
            "median_process_count": dm.get("median_process_count"),
            "median_idle_cpu_s": dm.get("median_idle_cpu_s"),
            "median_idle_cpu_pct": dm.get("median_idle_cpu_pct"),
            **_series_counts(dm),
        }

    png_dur_metric = None
    if isinstance(pd, dict):
        png_dur_metric = {
            "requirement": "E00-REQ-34",
            "p95_duration_ms": pd.get("p95_duration_ms"),
            "p95_duration_s": pd.get("p95_duration_s"),
            "median_duration_ms": pd.get("median_duration_ms"),
            "max_duration_ms": pd.get("max_duration_ms"),
            **_series_counts(pd),
        }

    png_mem_metric = None
    if isinstance(pm, dict):
        png_mem_metric = {
            "requirement": "E00-REQ-34",
            "p95_peak_rss_bytes": pm.get("p95_peak_rss_bytes"),
            "median_peak_rss_bytes": pm.get("median_peak_rss_bytes"),
            "max_peak_rss_bytes": pm.get("max_peak_rss_bytes"),
            "floor_peak_rss_bytes": png.get("floor_peak_rss_bytes"),
            "memory_method": png.get("memory_method"),
            "child_accounting": pm.get("child_accounting"),
            **_series_counts(pm),
        }

    device = {
        key: prov.get(key)
        for key in (
            "os",
            "os_version",
            "arch",
            "cpu",
            "memory_bytes",
            "device_class",
            "device_note",
            "frame_kind",
            "thresholds",
            "git_dirty",
            "pin_version",
            "pin_valid",
            "baseline_eligible",
        )
    }

    req = valid_report.get("requested") or {}
    return {
        "requirements": ["E00-REQ-32", "E00-REQ-33", "E00-REQ-34"],
        "available": True,
        "source": "baseline.json",
        "outcome": baseline_check.get("outcome"),
        "baseline_status": valid_report.get("baseline_status"),
        "smoke_mode": req.get("smoke_mode"),
        "stats_verified": True,
        "stats_problems": [],
        "reference_device_note": REFERENCE_DEVICE_NOTE,
        "device": device,
        "requested": dict(req),
        "replacements": dict(valid_report.get("replacements") or {}),
        "methods": dict(valid_report.get("methods") or {}),
        "metrics": {
            "startup_to_input": startup_metric,
            "desktop_memory": desktop_mem_metric,
            "png_cli_duration": png_dur_metric,
            "png_cli_peak_memory": png_mem_metric,
        },
    }


def sanitize_markdown_text(value, max_len=200):
    """Make report text safe for one-line Markdown tables and simulation output."""
    raw = "" if value is None else str(value)
    cleaned = []
    for ch in raw:
        if ch in ("\r", "\n", "\t"):
            cleaned.append(" ")
        elif ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F:
            continue
        else:
            cleaned.append(ch)
    s = " ".join("".join(cleaned).split())
    s = (
        s.replace("|", "\\|")
        .replace("`", "'")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("@", "\\@")
    )
    if s.startswith("#"):
        s = "\\" + s
    if len(s) > max_len:
        s = s[:max_len].rstrip("\\")
        amp = s.rfind("&")
        if amp != -1 and ";" not in s[amp:]:
            s = s[:amp]
    return s


def _fmt_mib(num_bytes):
    if num_bytes is None:
        return "n/a"
    return f"{num_bytes / (1024 * 1024):.1f} MiB"


def _fmt_desktop_mem(dm):
    if not isinstance(dm, dict):
        return "n/a"
    mem = dm.get("median_combined_memory_bytes")
    if mem is None:
        return "n/a"
    base = _fmt_mib(mem)
    settle = dm.get("settle_s")
    if isinstance(settle, (int, float)) and not isinstance(settle, bool) and math.isfinite(settle):
        s_str = str(int(settle)) if float(settle).is_integer() else f"{settle:g}"
        return f"{base} at {s_str} s"
    return base


def _fmt_ms(val):
    if val is None:
        return "n/a"
    return f"{val:.1f} ms"


def _fmt_check_cell(check):
    if not isinstance(check, dict):
        return "absent"
    outcome = sanitize_markdown_text(check.get("outcome", "unknown"))
    counts = check.get("case_counts") or {}
    total = counts.get("total", 0)
    passed = counts.get("passed", 0)
    na = counts.get("not_applicable", 0)
    if total:
        na_str = f", {na} n/a" if na else ""
        detail = f"{outcome} ({passed}/{total}{na_str})"
    else:
        detail = outcome
    reason = check.get("reason")
    if outcome != "passed" and reason:
        detail = sanitize_markdown_text(f"{detail} — {reason}")
    return sanitize_markdown_text(detail)


def render_markdown_summary(combined, mandatory_checks):
    """Short Markdown summary of the combined report for the CI job summary."""
    rev = sanitize_markdown_text(combined.get("revision", "unknown"))
    overall = sanitize_markdown_text(combined.get("outcome", "unknown"))
    lines = [
        "# Blood Browser Foundation Report",
        "",
        f"- **Revision:** `{rev}`",
        f"- **Overall outcome:** `{overall}`",
    ]
    if combined.get("platform_jobs_result") is not None:
        lines.append(f"- **Platform jobs result:** `{sanitize_markdown_text(combined['platform_jobs_result'])}`")
    ctx = combined.get("ci_context") or {}
    if ctx.get("pr_head_sha"):
        lines.append(f"- **PR head SHA:** `{sanitize_markdown_text(ctx['pr_head_sha'])}`")
    if ctx.get("event"):
        lines.append(f"- **Event:** `{sanitize_markdown_text(ctx['event'])}`")

    lines.extend(["", "## Platforms", "", "| OS | Outcome | Reason |", "|---|---|---|"])
    platforms = combined.get("platforms") or {}
    for os_name in ("linux", "macos"):
        p = platforms.get(os_name) or {}
        reason = sanitize_markdown_text(p.get("reason") or "-")
        p_out = sanitize_markdown_text(p.get("outcome", "untested"))
        lines.append(f"| {os_name} | `{p_out}` | {reason} |")

    lines.extend(["", "## Mandatory Checks", "", "| Check | Linux | macOS |", "|---|---|---|"])
    linux_checks = (platforms.get("linux") or {}).get("checks") or {}
    macos_checks = (platforms.get("macos") or {}).get("checks") or {}
    for name in mandatory_checks:
        lines.append(f"| `{name}` | {_fmt_check_cell(linux_checks.get(name))} | {_fmt_check_cell(macos_checks.get(name))} |")

    lines.extend([
        "",
        "## Evidence Summary",
        "",
        "| OS | Native S2 pixels | PNG S2 | Sandbox | IPC | Startup p95 | Desktop memory | PNG CLI p95 | PNG peak RSS | Baseline |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ])
    for os_name in ("linux", "macos"):
        p = platforms.get(os_name) or {}
        ev = p.get("evidence") or {}
        px = (ev.get("pixel_comparisons") or {}).get("native_window") or {}
        png_ev = (ev.get("pixel_comparisons") or {}).get("png") or {}
        sb = ((ev.get("access_decisions") or {}).get("sandbox") or {}).get("summary") or {}
        ipc = ((ev.get("access_decisions") or {}).get("ipc") or {}).get("summary") or {}
        base = ev.get("baseline") or {}
        m = base.get("metrics") or {}
        st = m.get("startup_to_input") or {}
        dm = m.get("desktop_memory") or {}
        pd = m.get("png_cli_duration") or {}
        pm = m.get("png_cli_peak_memory") or {}

        px_str = (
            f"{px['total_compared_pixels']} px ({px['total_mismatched_pixels']} bad)"
            if px.get("available") and px.get("total_compared_pixels") is not None
            else "n/a"
        )
        png_str = sanitize_markdown_text(png_ev.get("outcome") or "n/a")
        sb_str = f"{sb['passed']}/{sb['total']} ({sb['denied_observed']} denied)" if sb else "n/a"
        ipc_str = f"{ipc['passed']}/{ipc['total']}" if ipc else "n/a"
        b_status = base.get("baseline_status") or "n/a"
        if st.get("valid_runs") is not None:
            b_status = f"{b_status} ({st['valid_runs']}/{st['attempted_runs']} valid, {st['excluded_runs']} excl)"
        lines.append(
            f"| {os_name} | {sanitize_markdown_text(px_str)} | {png_str} | {sb_str} | {ipc_str} | "
            f"{_fmt_ms(st.get('p95_startup_to_input_ms'))} | "
            f"{_fmt_desktop_mem(dm)} | "
            f"{_fmt_ms(pd.get('p95_duration_ms'))} | "
            f"{_fmt_mib(pm.get('p95_peak_rss_bytes'))} | {sanitize_markdown_text(b_status)} |"
        )

    lines.extend(["", f"> {REFERENCE_DEVICE_NOTE}", ""])
    return "\n".join(lines)
