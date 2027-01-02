"""Baseline report structure, consistency, and evidence helpers (E00-S9).

Pure module moved out of tools/report_evidence.py and tools/report_validate.py.
Standard library plus tools/baseline_stats.py; no network, no subprocesses.
"""

import math

import baseline_stats as bs
from report_summary import REFERENCE_DEVICE_NOTE


def _is_nonneg_int(value):
    return type(value) is int and value >= 0


def _is_nonneg_num(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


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


def check_baseline_internal_consistency(data, target_os, expected_revision):
    """Extra provenance/group/case consistency checks on top of verify_report_stats."""
    problems = []
    prov = data.get("provenance")
    if not isinstance(prov, dict):
        problems.append("baseline missing provenance")
    else:
        if prov.get("revision") != expected_revision:
            problems.append(f"provenance.revision {prov.get('revision')!r} != {expected_revision!r}")
        if prov.get("os") != target_os:
            problems.append(f"provenance.os {prov.get('os')!r} != {target_os!r}")

    groups = data.get("groups")
    if isinstance(groups, dict):
        for gname, group in groups.items():
            if not isinstance(group, dict):
                problems.append(f"groups.{gname}: not an object")
                continue
            cfg = group.get("config") or {}
            if cfg.get("revision") != expected_revision:
                problems.append(f"groups.{gname}.config.revision mismatch")
            if cfg.get("os") != target_os:
                problems.append(f"groups.{gname}.config.os {cfg.get('os')!r} != {target_os!r}")

    # Verify case-level observed stats match the verified group statistics.
    cases_by_id = {
        c.get("id"): c
        for c in (data.get("cases") or [])
        if isinstance(c, dict) and isinstance(c.get("id"), str)
    }
    if isinstance(groups, dict):
        desk = (groups.get(f"{target_os}_desktop") or {}).get("statistics") or {}
        png = (groups.get(f"{target_os}_png") or {}).get("statistics") or {}
        pairs = (
            ("desktop-startup", desk.get("startup")),
            ("desktop-memory", desk.get("memory")),
            ("png-duration", png.get("duration")),
            ("png-memory", png.get("memory")),
        )
        for cid, gstat in pairs:
            case = cases_by_id.get(cid)
            if not case or not isinstance(case.get("observed"), dict) or not isinstance(gstat, dict):
                continue
            obs = case["observed"]
            for key, want in gstat.items():
                if key not in obs:
                    continue
                got = obs[key]
                if isinstance(want, float) and isinstance(got, (int, float)):
                    if not (math.isfinite(got) and math.isclose(got, want, rel_tol=0.0, abs_tol=1e-6)):
                        problems.append(f"cases.{cid}.observed.{key}: {got!r} != group stat {want!r}")
                elif got != want:
                    problems.append(f"cases.{cid}.observed.{key}: {got!r} != group stat {want!r}")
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
    modes = req.get("modes")
    if (
        req.get("both_modes") is not True
        or not isinstance(modes, list)
        or any(not isinstance(m, str) for m in modes)
        or set(modes) != {"desktop", "png"}
    ):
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
