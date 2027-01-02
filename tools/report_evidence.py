"""Evidence extraction and PNG stats verification (E00-S9).

Pure helpers for tools/platform_report.py. Standard library only, no network,
no subprocesses. Reuses tools/png_probe.py stats helpers for PNG recomputation
and presents S8 numbers that tools/baseline_stats.py already verified.
"""

import math

import png_probe
from report_baseline import (  # noqa: F401
    _unavailable_baseline,
    check_baseline_groups_complete,
    extract_baseline_evidence,
    validate_baseline_structure,
)
from report_summary import (  # noqa: F401
    REFERENCE_DEVICE_NOTE,
    render_markdown_summary,
    sanitize_markdown_text,
)

REQUIRED_PNG_CONFIGS = ("no_display", "no_gpu_driver")


def _is_nonneg_int(value):
    return type(value) is int and value >= 0


def _is_pos_int(value):
    return type(value) is int and value > 0


def _is_nonneg_num(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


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


def _stat_equal(got, expected, tol=1e-9):
    if isinstance(expected, float) or isinstance(got, float):
        return _float_close(got, expected, tol=tol)
    return got == expected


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
        if alpha_runs is not None and (not isinstance(alpha_runs, list) or any(not isinstance(s, dict) for s in alpha_runs)):
            problems.append(f"configurations.{cname}: malformed alpha_runs")
            continue
        if any(
            not isinstance(s, dict)
            or "duration_s" not in s
            or (s["duration_s"] is not None and not _is_nonneg_num(s["duration_s"]))
            or (passed and s["duration_s"] is None)
            for s in dur_runs
        ):
            problems.append(f"configurations.{cname}: malformed duration_runs entry")
            continue
        if any(
            not isinstance(s, dict)
            or "peak_rss_bytes" not in s
            or (s["peak_rss_bytes"] is not None and not _is_nonneg_int(s["peak_rss_bytes"]))
            or (passed and s["peak_rss_bytes"] is None)
            for s in mem_runs
        ):
            problems.append(f"configurations.{cname}: malformed memory_runs entry")
            continue
        floor = rep_stats.get("floor_peak_rss_bytes")
        if floor is not None and not _is_nonneg_num(floor):
            problems.append(f"configurations.{cname}.stats.floor_peak_rss_bytes: invalid type")
            continue
        if passed:
            if not isinstance(alpha_runs, list) or not alpha_runs:
                problems.append(f"configurations.{cname}: missing or empty alpha_runs")
            if len(dur_runs) < png_probe.RUNS:
                problems.append(
                    f"configurations.{cname}: duration_runs has {len(dur_runs)} runs, expected at least {png_probe.RUNS}"
                )
            if len(mem_runs) < png_probe.RUNS:
                problems.append(
                    f"configurations.{cname}: memory_runs has {len(mem_runs)} runs, expected at least {png_probe.RUNS}"
                )
            for series_name, runs in (("duration_runs", dur_runs), ("alpha_runs", alpha_runs or []), ("memory_runs", mem_runs)):
                if any(not isinstance(s, dict) or s.get("matched") is not True for s in runs):
                    problems.append(f"configurations.{cname}.{series_name}: contains unmatched run(s)")

        want_dur = png_probe.summarize(dur_runs)
        want_mem = png_probe.memory_summary(
            mem_runs,
            floor,
            rep_stats.get("memory_method"),
        )
        want = {**want_dur, **want_mem}
        for key, expected in want.items():
            got = rep_stats.get(key)
            if not _stat_equal(got, expected):
                problems.append(f"configurations.{cname}.stats.{key}: reported {got!r} != recomputed {expected!r}")

        perf_case = cases_by_id.get(f"perf-{cname}")
        if perf_case and isinstance(perf_case.get("observed"), dict):
            obs = perf_case["observed"]
            for key in ("p95_duration_s", "max_duration_s", "p95_peak_rss_bytes", "max_peak_rss_bytes"):
                if key in obs and not _stat_equal(obs[key], want[key]):
                    problems.append(f"cases.perf-{cname}.{key}: reported {obs[key]!r} != recomputed {want[key]!r}")
    return problems


def _unavailable_pattern(error=None):
    out = {"available": False, "outcome": None, "cases": []}
    if error is not None:
        out["error"] = error
    return out


def _unavailable_frame(error=None):
    out = {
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
    if error is not None:
        out["error"] = error
    return out


def _unavailable_window(error=None):
    out = {"available": False, "source": "window.json", "outcome": None, "cases": []}
    if error is not None:
        out["error"] = error
    return out


def _unavailable_png(error=None):
    out = {
        "available": False,
        "source": "png.json",
        "outcome": None,
        "decode_compare_classification": None,
        "configurations": {},
    }
    if error is not None:
        out["error"] = error
    return out


def _unavailable_sandbox(error=None):
    out = {"available": False, "source": "sandbox.json", "outcome": None, "summary": None, "decisions": []}
    if error is not None:
        out["error"] = error
    return out


def _unavailable_ipc(error=None):
    out = {"available": False, "source": "ipc.json", "outcome": None, "summary": None, "decisions": []}
    if error is not None:
        out["error"] = error
    return out


def _extract_pattern_evidence(report):
    if report is None:
        return _unavailable_pattern()
    rows = []
    for c in report.get("cases") or []:
        if not isinstance(c, dict):
            raise TypeError("pattern case must be an object")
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
        return _unavailable_frame()
    total_px = 0
    total_bad = 0
    max_diffs = []
    tolerances = set()
    compared_count = 0
    all_matched = True
    ref_rows = []
    for c in report.get("cases") or []:
        if not isinstance(c, dict):
            raise TypeError("frame case must be an object")
        obs = c.get("observed")
        if not isinstance(obs, dict) or "compared_pixels" not in obs:
            continue
        compared_count += 1
        px = obs.get("compared_pixels")
        bad = obs.get("mismatched_pixels")
        md = obs.get("max_diff")
        tol = obs.get("tolerance")
        if not _is_nonneg_int(px):
            raise TypeError("compared_pixels must be a non-negative integer")
        total_px += px
        if bad is not None:
            if not _is_nonneg_int(bad):
                raise TypeError("mismatched_pixels must be a non-negative integer")
            total_bad += bad
        if md is not None:
            if not _is_nonneg_int(md):
                raise TypeError("max_diff must be a non-negative integer")
            max_diffs.append(md)
        if tol is not None:
            if not _is_nonneg_int(tol):
                raise TypeError("tolerance must be a non-negative integer")
            tolerances.add(tol)
        diff_ok = _is_nonneg_int(md) and _is_nonneg_int(tol) and md <= tol
        case_ok = c.get("outcome") == "passed" and px > 0 and bad == 0 and diff_ok and obs.get("sha_matches") is True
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
        return _unavailable_window()
    rows = []
    wanted = {"window_open", "window_reopen", "typed_characters_differ"}
    open_int_keys = (
        "field_changed_pixels",
        "field_changed_column_band_px",
        "typed_ink_columns",
        "resized_ink_columns",
    )
    diff_int_keys = ("open_width", "open_height", "reopen_width", "reopen_height")
    for c in report.get("cases") or []:
        if not isinstance(c, dict):
            raise TypeError("window case must be an object")
        cid = c.get("id")
        if not isinstance(cid, str) or cid not in wanted:
            continue
        passed = c.get("outcome") == "passed"
        raw_obs = c.get("observed")
        if passed:
            if not isinstance(raw_obs, dict):
                raise TypeError(f"{cid}: observed must be an object")
            obs = raw_obs
        elif raw_obs is None or isinstance(raw_obs, str):
            obs = {}
        elif isinstance(raw_obs, dict):
            obs = raw_obs
        else:
            raise TypeError(f"{cid}: observed must be an object or string")

        if cid in ("window_open", "window_reopen"):
            neg = obs.get("negative_control")
            if neg is None:
                neg = {}
            elif not isinstance(neg, dict):
                raise TypeError(f"{cid}: negative_control must be an object")
            if passed:
                if (
                    any(not _is_pos_int(obs.get(k)) for k in open_int_keys)
                    or obs.get("redrawn") is not True
                    or neg.get("caret_only") is not True
                ):
                    raise ValueError(f"{cid}: missing or invalid window evidence fields")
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
        else:
            if passed:
                if (
                    obs.get("different") is not True
                    or any(not _is_pos_int(obs.get(k)) for k in diff_int_keys)
                    or obs["reopen_width"] <= obs["open_width"]
                    or obs["reopen_height"] <= obs["open_height"]
                ):
                    raise ValueError(f"{cid}: missing or invalid typed_characters_differ evidence fields")
            rows.append({
                "id": cid,
                "requirement": c.get("requirement"),
                "outcome": c.get("outcome"),
                "different": obs.get("different"),
                "open_width": obs.get("open_width"),
                "open_height": obs.get("open_height"),
                "reopen_width": obs.get("reopen_width"),
                "reopen_height": obs.get("reopen_height"),
            })
    return {"available": True, "source": "window.json", "outcome": report.get("outcome"), "cases": rows}


def _extract_png_evidence(report):
    if report is None:
        return _unavailable_png()
    cases = report.get("cases") or []
    if not isinstance(cases, list) or any(not isinstance(c, dict) for c in cases):
        raise TypeError("png cases must be a list of objects")
    cases_by_id = {c["id"]: c for c in cases if isinstance(c.get("id"), str)}
    decode_case = cases_by_id.get("decode-compare-classification")
    configs = report.get("configurations")
    if configs is not None and not isinstance(configs, dict):
        raise TypeError("png configurations must be an object")
    configs_out = {}
    for cname, cfg in (configs or {}).items():
        if not isinstance(cfg, dict):
            raise TypeError("png configuration must be an object")
        dur_runs = cfg.get("duration_runs")
        alpha_runs = cfg.get("alpha_runs")
        mem_runs = cfg.get("memory_runs")
        for runs in (dur_runs, alpha_runs, mem_runs):
            if runs is not None and (not isinstance(runs, list) or any(not isinstance(s, dict) for s in runs)):
                raise TypeError("png runs must be a list of objects")
        stats_obj = cfg.get("stats")
        if stats_obj is not None and not isinstance(stats_obj, dict):
            raise TypeError("png stats must be an object")
        dur_runs, alpha_runs, mem_runs = dur_runs or [], alpha_runs or [], mem_runs or []
        file_case = cases_by_id.get(f"probe-png-file-{cname}")
        configs_out[cname] = {
            "reference_stdout_matched": f"{sum(bool(s.get('matched')) for s in dur_runs)}/{len(dur_runs)}",
            "alpha_stdout_matched": f"{sum(bool(s.get('matched')) for s in alpha_runs)}/{len(alpha_runs)}",
            "memory_runs_matched": f"{sum(bool(s.get('matched')) for s in mem_runs)}/{len(mem_runs)}",
            "file_case_outcome": file_case.get("outcome") if file_case else None,
            "stats": dict(stats_obj or {}),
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


def _extract_sandbox_evidence(sandbox):
    if sandbox is None:
        return _unavailable_sandbox()
    cases = sandbox.get("cases") or []
    if not isinstance(cases, list) or any(not isinstance(c, dict) for c in cases):
        raise TypeError("sandbox cases must be a list of objects")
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
    return {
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


def _extract_ipc_evidence(ipc):
    if ipc is None:
        return _unavailable_ipc()
    cases = ipc.get("cases") or []
    if not isinstance(cases, list) or any(not isinstance(c, dict) for c in cases):
        raise TypeError("ipc cases must be a list of objects")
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
    return {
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


def _document_evidence(report):
    cases = report["cases"] if report else []
    fields = ("id", "requirement", "expected", "observed", "outcome", "errno", "control_connected",
              "attempts", "accepted", "denied", "swaps", "child_gone")
    return {
        "available": report is not None,
        "source": "document.json",
        "outcome": report["outcome"] if report else None,
        "summary": {"total": len(cases), "passed": sum(c["outcome"] == "passed" for c in cases)},
        "decisions": [{k: c[k] for k in fields if k in c} for c in cases],
    }


def _shell_evidence(report):
    cases = report.get("cases") or [] if report else []
    if not isinstance(cases, list) or any(not isinstance(c, dict) for c in cases):
        raise TypeError("shell cases must be a list of objects")
    fields = ("id", "requirement", "expected", "observed", "outcome")
    return {
        "available": report is not None,
        "source": "shell.json",
        "outcome": report.get("outcome") if report else None,
        "summary": {
            "total": len(cases),
            "passed": sum(c.get("outcome") == "passed" for c in cases),
            "failed": sum(c.get("outcome") == "failed" for c in cases),
            "untested": sum(c.get("outcome") == "untested" for c in cases),
            "not_applicable": sum(c.get("outcome") == "not_applicable" for c in cases),
        },
        "verdicts": [{k: c[k] for k in fields if k in c} for c in cases],
    }


def extract_access_decisions(valid_reports):
    """E00-REQ-31: expected and observed access decisions from sandbox and IPC."""
    return {
        "requirement": "E00-REQ-31",
        "sandbox": _extract_sandbox_evidence(valid_reports.get("sandbox")),
        "ipc": _extract_ipc_evidence(valid_reports.get("ipc")),
        "document": _document_evidence(valid_reports.get("document")),
    }


def extract_platform_evidence(checks, valid_reports, target_os):
    """Extract all evidence sections safely; never stops the platform report."""
    def _run(check_name, fn, unavailable_fn):
        try:
            return fn()
        except Exception as exc:
            err_name = type(exc).__name__
            chk = checks.get(check_name)
            if isinstance(chk, dict) and chk.get("outcome") != "failed":
                msg = f"internal error: {err_name}"
                chk["outcome"] = "failed"
                chk["reason"] = msg
                if "smoke_only" in chk:
                    chk["smoke_only"] = False
                chk["failed_cases"].append({
                    "id": f"{check_name}-internal-error",
                    "requirement": None,
                    "reason": msg,
                })
            return unavailable_fn(error=err_name)

    return {
        "pixel_comparisons": {
            "requirement": "E00-REQ-30",
            "pattern": _run("pattern", lambda: _extract_pattern_evidence(valid_reports.get("pattern")), _unavailable_pattern),
            "native_window": _run("frame", lambda: extract_frame_evidence(valid_reports.get("frame")), _unavailable_frame),
            "window_probe": _run("window", lambda: _extract_window_evidence(valid_reports.get("window")), _unavailable_window),
            "png": _run("png", lambda: _extract_png_evidence(valid_reports.get("png")), _unavailable_png),
        },
        "access_decisions": {
            "requirement": "E00-REQ-31",
            "sandbox": _run("sandbox", lambda: _extract_sandbox_evidence(valid_reports.get("sandbox")), _unavailable_sandbox),
            "document": _run("document", lambda: _document_evidence(valid_reports.get("document")),
                             lambda error=None: _document_evidence(None)),
            "ipc": _run("ipc", lambda: _extract_ipc_evidence(valid_reports.get("ipc")), _unavailable_ipc),
        },
        "shell": _run(
            "shell",
            lambda: _shell_evidence(valid_reports.get("shell")),
            lambda error=None: _shell_evidence(None),
        ),
        "baseline": _run(
            "baseline",
            lambda: extract_baseline_evidence(checks["baseline"], valid_reports.get("baseline"), target_os),
            lambda error=None: _unavailable_baseline(checks["baseline"], error=error),
        ),
    }
