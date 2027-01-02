"""Evidence extraction and PNG stats verification (E00-S9).

Pure helpers for tools/platform_report.py. Standard library only, no network,
no subprocesses. Reuses tools/png_probe.py stats helpers for PNG recomputation
and presents S8 numbers that tools/baseline_stats.py already verified.
"""

import math

import baseline_stats as bs
import png_probe
from report_summary import (  # noqa: F401
    REFERENCE_DEVICE_NOTE,
    render_markdown_summary,
    sanitize_markdown_text,
)

REQUIRED_PNG_CONFIGS = ("no_display", "no_gpu_driver")


def _is_nonneg_int(value):
    return type(value) is int and value >= 0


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


def _baseline_sample_problem(sample, prefix):
    if not isinstance(sample, dict):
        return f"{prefix}: must be an object"
    ext = sample.get("external_sandbox")
    if ext is not None and not isinstance(ext, dict):
        return f"{prefix}.external_sandbox: must be an object"
    if isinstance(ext, dict) and ext.get("reasons") is not None:
        if not isinstance(ext["reasons"], list) or any(not isinstance(r, str) for r in ext["reasons"]):
            return f"{prefix}.external_sandbox.reasons: invalid"
    if sample.get("sandbox_error") is not None and not isinstance(sample["sandbox_error"], str):
        return f"{prefix}.sandbox_error: must be a string"
    fsha = sample.get("frame_sha")
    if (fsha is not None and type(fsha) is not int) or (sample.get("valid") and type(fsha) is not int):
        return f"{prefix}.frame_sha: must be an integer"
    return None


def validate_baseline_structure(data, target_os):
    """Validate nested container and sample types before calling baseline_stats helpers."""
    problems = [f"baseline.{f}: must be an object" for f in ("frame", "provenance", "requested", "groups") if not isinstance(data.get(f), dict)]
    problems += [f"baseline.{f}: must be an object" for f in ("replacements", "methods") if data.get(f) is not None and not isinstance(data.get(f), dict)]
    if problems:
        return problems

    req = data["requested"]
    modes = req.get("modes")
    if modes is not None and (not isinstance(modes, list) or any(not isinstance(m, str) for m in modes)):
        problems.append("baseline.requested.modes: must be a list of strings")
    if req.get("overrides") is not None and not isinstance(req["overrides"], list):
        problems.append("baseline.requested.overrides: must be a list")

    for gname, group in data["groups"].items():
        if not isinstance(group, dict):
            problems.append(f"groups.{gname}: must be an object")
            continue
        cfg, raw, rep_stats = group.get("config"), group.get("raw_samples"), group.get("statistics")
        if not isinstance(cfg, dict) or cfg.get("mode") not in ("desktop", "png"):
            problems.append(f"groups.{gname}.config: invalid config or mode")
            continue
        if cfg["mode"] == "desktop" and cfg.get("settle_s") is not None and not _is_nonneg_num(cfg["settle_s"]):
            problems.append(f"groups.{gname}.config.settle_s: invalid number")
        if not isinstance(raw, dict) or not isinstance(rep_stats, dict):
            problems.append(f"groups.{gname}: raw_samples and statistics must be objects")
            continue
        for skey, samples in raw.items():
            if not isinstance(samples, list):
                problems.append(f"groups.{gname}.raw_samples.{skey}: must be a list")
                continue
            for idx, sample in enumerate(samples):
                err = _baseline_sample_problem(sample, f"groups.{gname}.raw_samples.{skey}[{idx}]")
                if err:
                    problems.append(err)
                    break
        for skey, st in rep_stats.items():
            if st is not None and not isinstance(st, dict):
                problems.append(f"groups.{gname}.statistics.{skey}: must be an object")
            elif isinstance(st, dict) and st.get("excluded_reasons") is not None and not isinstance(st["excluded_reasons"], dict):
                problems.append(f"groups.{gname}.statistics.{skey}.excluded_reasons: must be an object")
    return problems


def check_baseline_groups_complete(data, target_os, *, require_full):
    """Require both <os>_desktop and <os>_png groups with requested valid samples per series."""
    problems = []
    req = data.get("requested")
    if not isinstance(req, dict):
        return ["baseline missing requested metadata"]
    req_runs, req_settle = req.get("runs"), req.get("settle_s")
    if not _is_nonneg_int(req_runs) or req_runs < 1:
        return [f"baseline requested.runs invalid: {req_runs!r}"]
    if require_full and req_runs < bs.MIN_BASELINE_RUNS:
        problems.append(f"baseline requested.runs {req_runs} < {bs.MIN_BASELINE_RUNS}")
    if not _is_nonneg_num(req_settle) or req_settle <= 0:
        problems.append(f"baseline requested.settle_s invalid: {req_settle!r}")
    elif require_full and req_settle < bs.MIN_SETTLE_S:
        problems.append(f"baseline requested.settle_s {req_settle} < {bs.MIN_SETTLE_S}")
    if req.get("both_modes") is not True or set(req.get("modes") or []) != {"desktop", "png"}:
        problems.append("baseline must request both desktop and png modes")
    if req.get("overrides"):
        problems.append("baseline has binary overrides")

    groups = data.get("groups")
    if not isinstance(groups, dict):
        return problems + ["baseline missing groups"]

    min_valid = max(req_runs, bs.MIN_BASELINE_RUNS) if require_full else req_runs
    for gname, want_mode, series_keys in ((f"{target_os}_desktop", "desktop", ("startup", "memory")), (f"{target_os}_png", "png", ("duration", "memory"))):
        group = groups.get(gname)
        if not isinstance(group, dict):
            problems.append(f"missing required baseline group: {gname}")
            continue
        cfg, stats_map = group.get("config"), group.get("statistics")
        if not isinstance(cfg, dict) or cfg.get("mode") != want_mode or cfg.get("os") != target_os:
            problems.append(f"{gname}: invalid config mode or os")
        if not isinstance(stats_map, dict):
            problems.append(f"{gname}: missing statistics")
            continue
        for skey in series_keys:
            st = stats_map.get(skey)
            if not isinstance(st, dict):
                problems.append(f"{gname}.{skey}: missing statistics")
                continue
            vr = st.get("valid_runs")
            if not _is_nonneg_int(vr) or vr < min_valid:
                problems.append(f"{gname}.{skey}: valid_runs {vr!r} < required {min_valid}")
            if require_full and st.get("complete") is not True:
                problems.append(f"{gname}.{skey}: not complete")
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


def _unavailable_baseline(baseline_check, error=None):
    out = {
        "requirements": ["E00-REQ-32", "E00-REQ-33", "E00-REQ-34"],
        "available": False,
        "source": "baseline.json",
        "outcome": baseline_check.get("outcome") if isinstance(baseline_check, dict) else None,
        "baseline_status": (baseline_check.get("reason") if isinstance(baseline_check, dict) else None) or "unavailable",
        "smoke_mode": None,
        "stats_verified": baseline_check.get("stats_verified", False) if isinstance(baseline_check, dict) else False,
        "stats_problems": baseline_check.get("stats_problems", []) if isinstance(baseline_check, dict) else [],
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
        return _unavailable_window()
    rows = []
    wanted = {"window_open", "window_reopen", "typed_characters_differ"}
    for c in report.get("cases") or []:
        if not isinstance(c, dict):
            raise TypeError("window case must be an object")
        cid = c.get("id")
        if cid not in wanted:
            continue
        obs = c.get("observed")
        if obs is None:
            obs = {}
        elif not isinstance(obs, dict):
            if isinstance(obs, str):
                obs = {}
            else:
                raise TypeError("window observed must be an object or string")
        neg = obs.get("negative_control")
        if neg is None:
            neg = {}
        elif not isinstance(neg, dict):
            raise TypeError("window negative_control must be an object")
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
        return _unavailable_png()
    cases = report.get("cases") or []
    if not isinstance(cases, list) or any(not isinstance(c, dict) for c in cases):
        raise TypeError("png cases must be a list of objects")
    cases_by_id = {c.get("id"): c for c in cases}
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


def extract_access_decisions(valid_reports):
    """E00-REQ-31: expected and observed access decisions from sandbox and IPC."""
    return {
        "requirement": "E00-REQ-31",
        "sandbox": _extract_sandbox_evidence(valid_reports.get("sandbox")),
        "ipc": _extract_ipc_evidence(valid_reports.get("ipc")),
    }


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
    excl = stat.get("excluded_reasons")
    return {
        "status": stat.get("status"),
        "complete": bool(stat.get("complete")),
        "attempted_runs": stat.get("attempted_runs"),
        "valid_runs": stat.get("valid_runs"),
        "excluded_runs": stat.get("excluded_runs"),
        "excluded_reasons": dict(excl) if isinstance(excl, dict) else {},
    }


def extract_baseline_evidence(baseline_check, valid_report, target_os):
    """E00-REQ-32, 33, 34: S8 numbers with counts, exclusions, device and note."""
    if valid_report is None:
        return _unavailable_baseline(baseline_check)

    def _opt_dict(obj, name):
        if obj is None:
            return {}
        if not isinstance(obj, dict):
            raise TypeError(f"{name} must be an object")
        return obj

    prov = _opt_dict(valid_report.get("provenance"), "provenance")
    groups = _opt_dict(valid_report.get("groups"), "groups")
    desk = _opt_dict(groups.get(f"{target_os}_desktop"), "desktop group")
    png = _opt_dict(groups.get(f"{target_os}_png"), "png group")
    d_stats = _opt_dict(desk.get("statistics"), "desktop statistics")
    p_stats = _opt_dict(png.get("statistics"), "png statistics")
    st = d_stats.get("startup")
    dm = d_stats.get("memory")
    pd = p_stats.get("duration")
    pm = p_stats.get("memory")
    for name, val in (("startup", st), ("desktop memory", dm), ("png duration", pd), ("png memory", pm)):
        if val is not None and not isinstance(val, dict):
            raise TypeError(f"{name} stats must be an object")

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

    req = _opt_dict(valid_report.get("requested"), "requested")
    repl = _opt_dict(valid_report.get("replacements"), "replacements")
    meth = _opt_dict(valid_report.get("methods"), "methods")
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
        "replacements": dict(repl),
        "methods": dict(meth),
        "metrics": {
            "startup_to_input": startup_metric,
            "desktop_memory": desktop_mem_metric,
            "png_cli_duration": png_dur_metric,
            "png_cli_peak_memory": png_mem_metric,
        },
    }


def extract_platform_evidence(checks, valid_reports, target_os):
    """Extract all evidence sections safely; never stops the platform report."""
    def _run(check_name, fn, unavailable_fn):
        try:
            return fn()
        except Exception as exc:
            err_name = type(exc).__name__
            chk = checks.get(check_name)
            if isinstance(chk, dict) and chk.get("outcome") == "passed":
                msg = f"internal error: {err_name}"
                chk["outcome"] = "failed"
                chk["reason"] = msg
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
            "ipc": _run("ipc", lambda: _extract_ipc_evidence(valid_reports.get("ipc")), _unavailable_ipc),
        },
        "baseline": _run(
            "baseline",
            lambda: extract_baseline_evidence(checks["baseline"], valid_reports.get("baseline"), target_os),
            lambda error=None: _unavailable_baseline(checks["baseline"], error=error),
        ),
    }
