#!/usr/bin/env python3
"""Per-OS and combined CI platform report builder (E00-S9, E00-REQ-27..34).

Subcommands:
  build   --os linux|macos --revision SHA --in DIR --out FILE [--baseline FILE]
  combine --revision SHA [--linux FILE] [--macos FILE] --out FILE [--summary FILE]

Standard library only; no network calls, no subprocesses. Every mandatory check
report is validated for schema, check name, OS, revision, case outcomes
(recomputed via common.overall), and raw-sample statistics integrity (baseline
via baseline_stats.verify_report_stats and PNG via report_evidence). Missing or
stale reports become `untested` with the reason; malformed or contradictory
reports become `failed`. Skipped is never passed.
"""

import argparse
import json
import math
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import baseline_stats as bs  # noqa: E402
import common  # noqa: E402
import report_evidence as ev  # noqa: E402

SCHEMA_VERSION = 1
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

MANDATORY_CHECKS = (
    "toolchain",
    "depgraph",
    "pattern",
    "png",
    "ipc",
    "sandbox",
    "window",
    "frame",
    "baseline",
)
VALID_OS = ("linux", "macos")
EXPECTED_PLATFORM_OS = {"linux": "linux", "macos": "darwin"}
VALID_REPORT_OUTCOMES = {"passed", "failed", "untested"}
VALID_CASE_OUTCOMES = {"passed", "failed", "untested", "not_applicable"}
EXPECTED_TOOLCHAIN_OUTPUT = "blood-probe 1\nchecksum 2426689733\n"

# Single source of truth for documented OS-runner limits that stay `untested`
# (and block the release simulation) without failing a normal PR job.
KNOWN_LIMITS = {
    ("macos", "window", "req06_no_window_server"): (
        "macOS 15 runner always has a window-server session; no-display case cannot be exercised"
    ),
}

SMOKE_CASE_ID = "baseline-sample-requirement"

# Minimum case counts matching CI reports per (os, check). Full 30-run baseline
# emits 10 cases; smoke mode adds baseline-sample-requirement (11 cases).
MIN_CASES = {
    ("linux", "depgraph"): 16, ("linux", "pattern"): 2, ("linux", "png"): 22,
    ("linux", "ipc"): 65, ("linux", "sandbox"): 76, ("linux", "window"): 10,
    ("linux", "frame"): 59, ("linux", "baseline"): 10,
    ("macos", "depgraph"): 16, ("macos", "pattern"): 2, ("macos", "png"): 20,
    ("macos", "ipc"): 63, ("macos", "sandbox"): 38, ("macos", "window"): 5,
    ("macos", "frame"): 42, ("macos", "baseline"): 10,
}


def is_known_limit(os_name, check_name, case_id):
    return (os_name, check_name, case_id) in KNOWN_LIMITS


def min_cases(os_name, check_name, *, smoke_baseline=False):
    """Expected minimum case count for (os_name, check_name), or None."""
    base = MIN_CASES.get((os_name, check_name))
    if base is None:
        return None
    return base + 1 if (check_name == "baseline" and smoke_baseline) else base


def case_count_problem(os_name, check_name, total, *, smoke_baseline=False):
    """Return error text if total is missing/below the OS/check minimum, else None."""
    need = min_cases(os_name, check_name, smoke_baseline=smoke_baseline)
    if need is None:
        return None
    if type(total) is not int or total < need:
        shown = total if type(total) is int else 0
        return f"incomplete report: {shown} cases, expected at least {need}"
    return None


def valid_sha(value):
    return isinstance(value, str) and bool(SHA_RE.fullmatch(value))


def _case_reason(case):
    obs = case.get("observed")
    if isinstance(obs, dict):
        for key in ("untested_reason", "reason", "error"):
            val = obs.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()[:300]
        probs = obs.get("problems")
        if isinstance(probs, list) and probs:
            return "; ".join(str(p) for p in probs)[:300]
    elif isinstance(obs, str) and obs.strip():
        return obs.strip()[:300]
    probs = case.get("problems")
    if isinstance(probs, list) and probs:
        return "; ".join(str(p) for p in probs)[:300]
    if obs is not None:
        return json.dumps(obs, sort_keys=True)[:300]
    return f"outcome={case.get('outcome')}"


def _empty_counts():
    return {"total": 0, "passed": 0, "failed": 0, "untested": 0, "not_applicable": 0, "other": 0}


def _base_entry(check_name, present, outcome, reason=None, **extra):
    entry = {
        "check": check_name,
        "file": f"{check_name}.json",
        "present": present,
        "outcome": outcome,
        "reported_outcome": None,
        "revision": None,
        "platform": None,
        "reason": reason,
        "case_counts": _empty_counts(),
        "failed_cases": [],
        "untested_cases": [],
        "not_applicable_cases": [],
    }
    entry.update(extra)
    return entry


def _validate_toolchain_invariants(data):
    """Verify toolchain.json fields when no cases list is present."""
    problems = []
    compiler = data.get("compiler")
    if not isinstance(compiler, dict):
        problems.append("missing compiler metadata")
    else:
        if not isinstance(compiler.get("version"), str) or not compiler["version"].strip():
            problems.append("missing compiler version")
        for key in ("archive_sha256", "blood_sha256"):
            val = compiler.get(key)
            if not isinstance(val, str) or not HEX64_RE.fullmatch(val):
                problems.append(f"invalid compiler.{key}")
    runs = data.get("runs")
    if not isinstance(runs, list) or len(runs) < 2:
        problems.append("toolchain report requires at least 2 runs")
    else:
        bin_hashes, out_hashes = set(), set()
        for idx, run in enumerate(runs):
            if not isinstance(run, dict):
                problems.append(f"runs[{idx}] is not an object")
                continue
            bh = run.get("binary_sha256")
            oh = run.get("output_sha256")
            if not isinstance(bh, str) or not HEX64_RE.fullmatch(bh):
                problems.append(f"runs[{idx}].binary_sha256 invalid")
            else:
                bin_hashes.add(bh)
            if not isinstance(oh, str) or not HEX64_RE.fullmatch(oh):
                problems.append(f"runs[{idx}].output_sha256 invalid")
            else:
                out_hashes.add(oh)
        if len(bin_hashes) != 1:
            problems.append("toolchain runs have differing binary_sha256")
        if len(out_hashes) != 1:
            problems.append("toolchain runs have differing output_sha256")
    if data.get("identical") is not True:
        problems.append("toolchain identical flag is not true")
    if data.get("output") != EXPECTED_TOOLCHAIN_OUTPUT:
        problems.append("toolchain probe output does not match expected bytes")
    return problems


def _check_baseline_internal_consistency(data, target_os, expected_revision):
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


def validate_check(check_name, path, target_os, expected_revision):
    """Validate one mandatory check report. Returns (entry_dict, valid_report_or_None)."""
    path = Path(path)
    if not path.is_file():
        return _base_entry(check_name, False, "untested", "missing report file"), None

    try:
        raw_text = path.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return _base_entry(check_name, True, "failed", f"malformed report: {type(exc).__name__}"), None

    if not isinstance(data, dict):
        return _base_entry(check_name, True, "failed", "malformed report: root is not a JSON object"), None

    schema = data.get("schema")
    if type(schema) is not int or schema != SCHEMA_VERSION:
        return _base_entry(check_name, True, "failed", f"unexpected schema: {schema!r}"), None

    got_check = data.get("check")
    if got_check != check_name:
        return _base_entry(
            check_name, True, "failed", f"unexpected check name: {got_check!r}, expected {check_name!r}"
        ), None

    plat = data.get("platform")
    want_os = EXPECTED_PLATFORM_OS[target_os]
    if (
        not isinstance(plat, dict)
        or plat.get("os") != want_os
        or not isinstance(plat.get("arch"), str)
        or not plat["arch"].strip()
        or not isinstance(plat.get("os_version"), str)
    ):
        got_os = plat.get("os") if isinstance(plat, dict) else None
        return _base_entry(
            check_name,
            True,
            "failed",
            f"platform mismatch: report has {got_os!r}, expected {want_os!r}",
            platform=plat if isinstance(plat, dict) else None,
        ), None

    rev = data.get("revision")
    if not valid_sha(rev):
        return _base_entry(
            check_name,
            True,
            "failed",
            f"missing or invalid revision: {rev!r}",
            platform=plat,
        ), None

    if rev != expected_revision:
        return _base_entry(
            check_name,
            True,
            "untested",
            f"stale revision: report has {rev}, expected {expected_revision}",
            reported_outcome=data.get("outcome"),
            revision=rev,
            platform=plat,
        ), None

    reported = data.get("outcome")
    if reported == "skipped":
        return _base_entry(
            check_name,
            True,
            "failed",
            "skipped check is not accepted",
            reported_outcome=reported,
            revision=rev,
            platform=plat,
        ), None
    if reported not in VALID_REPORT_OUTCOMES:
        return _base_entry(
            check_name,
            True,
            "failed",
            f"invalid report outcome: {reported!r}",
            reported_outcome=reported,
            revision=rev,
            platform=plat,
        ), None

    entry = _base_entry(
        check_name,
        True,
        reported,
        reported_outcome=reported,
        revision=rev,
        platform=plat,
    )

    # Validate cases (toolchain.json legitimately omits `cases` and uses `runs`/`identical`).
    if check_name == "toolchain" and "cases" not in data:
        probs = _validate_toolchain_invariants(data)
        if probs:
            entry["outcome"] = "failed"
            entry["reason"] = "toolchain invariants failed: " + "; ".join(probs)
            entry["failed_cases"].append({
                "id": "toolchain-invariants",
                "requirement": "E00-REQ-01",
                "reason": "; ".join(probs),
            })
            return entry, None
        return entry, data

    cases = data.get("cases")
    if not isinstance(cases, list):
        entry["outcome"] = "failed"
        entry["reason"] = "malformed report: cases must be a list"
        return entry, None

    counts = _empty_counts()
    seen_ids = set()
    dup_id = None
    for idx, case in enumerate(cases):
        if (
            not isinstance(case, dict)
            or not isinstance(case.get("id"), str)
            or not case["id"].strip()
            or not isinstance(case.get("outcome"), str)
        ):
            entry["outcome"] = "failed"
            entry["reason"] = f"malformed case at index {idx}"
            return entry, None
        cid = case["id"]
        if cid in seen_ids and dup_id is None:
            dup_id = cid
        seen_ids.add(cid)
        counts["total"] += 1
        co = case["outcome"]
        if co in VALID_CASE_OUTCOMES:
            counts[co] += 1
        else:
            counts["other"] += 1
        if co == "failed":
            entry["failed_cases"].append({
                "id": cid,
                "requirement": case.get("requirement"),
                "reason": _case_reason(case),
            })
        elif co == "untested":
            entry["untested_cases"].append({
                "id": cid,
                "requirement": case.get("requirement"),
                "reason": _case_reason(case),
                "known_limit": is_known_limit(target_os, check_name, cid),
            })
        elif co == "not_applicable":
            entry["not_applicable_cases"].append({
                "id": cid,
                "requirement": case.get("requirement"),
                "reason": _case_reason(case),
            })
        elif co != "passed":
            entry["failed_cases"].append({
                "id": cid,
                "requirement": case.get("requirement"),
                "reason": f"invalid case outcome {co!r}: {_case_reason(case)}",
            })

    entry["case_counts"] = counts
    if dup_id is not None:
        entry["outcome"] = "failed"
        entry["reason"] = f"duplicate case id: {dup_id}"
        entry["failed_cases"].append({
            "id": f"{check_name}-duplicate-case-id",
            "requirement": None,
            "reason": entry["reason"],
        })
        return entry, None

    recomputed = common.overall(cases)
    if reported != recomputed:
        entry["outcome"] = "failed"
        entry["reason"] = f"contradictory outcome: reported {reported!r}, cases evaluate to {recomputed!r}"
        return entry, None
    entry["outcome"] = recomputed
    if not cases:
        entry["reason"] = str(data.get("reason") or "no cases recorded")

    if check_name == "toolchain":
        probs = _validate_toolchain_invariants(data)
        if probs:
            entry["outcome"] = "failed"
            entry["reason"] = "toolchain invariants failed: " + "; ".join(probs)
            entry["failed_cases"].append({
                "id": "toolchain-invariants",
                "requirement": "E00-REQ-01",
                "reason": "; ".join(probs),
            })
            return entry, None

    # Reject truncated reports unless the probe already failed or hit an unexpected untested case.
    if entry["outcome"] == "passed":
        count_err = case_count_problem(target_os, check_name, counts["total"])
    elif entry["outcome"] == "untested":
        has_unexpected = any(
            not u.get("known_limit") and not (check_name == "baseline" and u.get("id") == SMOKE_CASE_ID)
            for u in entry["untested_cases"]
        )
        if has_unexpected:
            count_err = None
        else:
            is_smoke = check_name == "baseline" and any(u.get("id") == SMOKE_CASE_ID for u in entry["untested_cases"])
            count_err = case_count_problem(target_os, check_name, counts["total"], smoke_baseline=is_smoke)
    else:
        count_err = None
    if count_err:
        entry["outcome"] = "failed"
        entry["reason"] = count_err
        entry["failed_cases"].append({"id": f"{check_name}-case-count", "requirement": None, "reason": count_err})
        return entry, None

    # Check-specific raw-sample statistics integrity checks.
    if check_name == "png":
        png_probs = ev.verify_png_report_stats(data)
        entry["stats_verified"] = not png_probs
        if png_probs:
            entry["stats_problems"] = png_probs
            entry["outcome"] = "failed"
            entry["reason"] = "png statistics mismatch: " + "; ".join(png_probs[:3])
            entry["failed_cases"].append({
                "id": "png-stats-integrity",
                "requirement": "E00-REQ-13",
                "reason": "; ".join(png_probs[:3]),
            })
            return entry, None

    if check_name == "baseline":
        stat_probs = bs.verify_report_stats(data) + _check_baseline_internal_consistency(
            data, target_os, expected_revision
        )
        stat_probs = list(dict.fromkeys(stat_probs))
        entry["stats_verified"] = not stat_probs
        if stat_probs:
            entry["stats_problems"] = stat_probs
            entry["outcome"] = "failed"
            entry["reason"] = "baseline statistics mismatch: " + "; ".join(stat_probs[:3])
            entry["failed_cases"].append({
                "id": "baseline-stats-integrity",
                "requirement": "E00-REQ-22, E00-REQ-23",
                "reason": "; ".join(stat_probs[:3]),
            })
            return entry, None

        if entry["outcome"] == "passed" and data.get("baseline_status") != "complete":
            entry["outcome"] = "failed"
            entry["reason"] = f"contradictory baseline_status: {data.get('baseline_status')!r} with outcome passed"
            return entry, None
        if data.get("baseline_status") == "failed" and entry["outcome"] != "failed":
            entry["outcome"] = "failed"
            entry["reason"] = f"contradictory baseline_status: 'failed' with outcome {entry['outcome']!r}"
            return entry, None

        req = data.get("requested") or {}
        untested_ids = [c["id"] for c in entry["untested_cases"]]
        is_clean_smoke = (
            entry["outcome"] == "untested"
            and req.get("smoke_mode") is True
            and untested_ids == ["baseline-sample-requirement"]
            and not req.get("overrides")
            and req.get("both_modes") is True
        )
        entry["smoke_only"] = is_clean_smoke
        if is_clean_smoke:
            entry["reason"] = "smoke run, not a baseline"

    if entry["outcome"] == "untested" and not entry["reason"]:
        if entry["untested_cases"]:
            if all(c.get("known_limit") for c in entry["untested_cases"]):
                ids = ", ".join(c["id"] for c in entry["untested_cases"])
                entry["reason"] = f"known limit: {ids}"
            else:
                first = next(c for c in entry["untested_cases"] if not c.get("known_limit"))
                entry["reason"] = f"{first['id']}: {first['reason']}"
        else:
            entry["reason"] = "untested"
    elif entry["outcome"] == "failed" and not entry["reason"] and entry["failed_cases"]:
        first = entry["failed_cases"][0]
        entry["reason"] = f"{first['id']}: {first['reason']}"

    return entry, data


def compute_platform_outcome(checks):
    """failed if any check failed; else untested if any check untested; else passed."""
    outcomes = [checks[name]["outcome"] for name in MANDATORY_CHECKS]
    if any(o not in ("passed", "untested") for o in outcomes):
        return "failed"
    if any(o == "untested" for o in outcomes):
        return "untested"
    return "passed"


def _platform_reason(checks, platform_outcome):
    if platform_outcome == "passed":
        return None
    parts = []
    for name in MANDATORY_CHECKS:
        c = checks[name]
        if platform_outcome == "failed" and c["outcome"] != "passed" and c["outcome"] != "untested":
            parts.append(f"{name}: {c.get('reason') or c['outcome']}")
        elif platform_outcome == "untested" and c["outcome"] == "untested":
            parts.append(f"{name}: {c.get('reason') or 'untested'}")
    return "; ".join(parts) if parts else platform_outcome


def build_platform_report(target_os, expected_revision, in_dir, baseline_path=None):
    """Build one OS platform report dict from the check reports in in_dir."""
    if target_os not in VALID_OS:
        raise ValueError(f"unsupported os: {target_os!r}")
    if not valid_sha(expected_revision):
        raise ValueError(f"invalid revision SHA: {expected_revision!r}")

    in_dir = Path(in_dir)
    checks = {}
    valid_reports = {}
    detected_platform = None

    for name in MANDATORY_CHECKS:
        report_path = Path(baseline_path) if (name == "baseline" and baseline_path) else (in_dir / f"{name}.json")
        entry, parsed = validate_check(name, report_path, target_os, expected_revision)
        checks[name] = entry
        if parsed is not None:
            valid_reports[name] = parsed
            if detected_platform is None and isinstance(entry.get("platform"), dict):
                detected_platform = entry["platform"]

    outcome = compute_platform_outcome(checks)
    evidence = {
        "pixel_comparisons": ev.extract_pixel_comparisons(valid_reports),
        "access_decisions": ev.extract_access_decisions(valid_reports),
        "baseline": ev.extract_baseline_evidence(checks["baseline"], valid_reports.get("baseline"), target_os),
    }

    return {
        "schema": SCHEMA_VERSION,
        "report_type": "platform_report",
        "os": target_os,
        "revision": expected_revision,
        "platform": detected_platform,
        "present": True,
        "outcome": outcome,
        "reason": _platform_reason(checks, outcome),
        "mandatory_checks": list(MANDATORY_CHECKS),
        "checks": checks,
        "evidence": evidence,
    }


def _absent_platform(os_name, expected_revision):
    return {
        "schema": SCHEMA_VERSION,
        "report_type": "platform_report",
        "os": os_name,
        "revision": expected_revision,
        "platform": None,
        "present": False,
        "outcome": "untested",
        "reason": "runner absent",
        "mandatory_checks": list(MANDATORY_CHECKS),
        "checks": {},
        "evidence": {},
    }


def _load_and_verify_platform_report(os_name, path, expected_revision):
    if path is None or not Path(path).is_file():
        return _absent_platform(os_name, expected_revision)

    def fail(reason, **extra):
        out = _absent_platform(os_name, expected_revision)
        out.update(present=True, outcome="failed", reason=reason, **extra)
        return out

    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return fail(f"malformed platform report: {type(exc).__name__}")

    if not isinstance(data, dict):
        return fail("malformed platform report: root is not an object")
    if type(data.get("schema")) is not int or data["schema"] != SCHEMA_VERSION:
        return fail(f"unexpected platform report schema: {data.get('schema')!r}")
    if data.get("report_type") != "platform_report":
        return fail(f"unexpected report_type: {data.get('report_type')!r}")
    if data.get("os") != os_name:
        return fail(f"platform report OS mismatch: {data.get('os')!r} != {os_name!r}")

    rep_rev = data.get("revision")
    if not valid_sha(rep_rev):
        return fail(f"invalid platform report revision: {rep_rev!r}")
    if rep_rev != expected_revision:
        out = _absent_platform(os_name, expected_revision)
        out.update(
            present=True,
            revision=rep_rev,
            outcome="untested",
            reason=f"stale platform report revision: has {rep_rev}, expected {expected_revision}",
        )
        return out

    checks = data.get("checks")
    if not isinstance(checks, dict) or any(name not in checks or not isinstance(checks[name], dict) for name in MANDATORY_CHECKS):
        return fail("platform report missing mandatory checks")

    for name in MANDATORY_CHECKS:
        c = checks[name]
        if c.get("outcome") not in VALID_REPORT_OUTCOMES:
            return fail(f"check {name} has invalid outcome {c.get('outcome')!r}")
        if c.get("outcome") == "passed":
            if c.get("revision") != expected_revision:
                return fail(f"check {name} claims passed on wrong revision")
            counts = c.get("case_counts") if isinstance(c.get("case_counts"), dict) else {}
            count_err = case_count_problem(os_name, name, counts.get("total"))
            if count_err:
                return fail(f"check {name} claims passed with {count_err}")

    recomputed = compute_platform_outcome(checks)
    if data.get("outcome") != recomputed:
        return fail(
            f"contradictory platform outcome: reported {data.get('outcome')!r}, checks evaluate to {recomputed!r}",
            checks=checks,
        )
    return data


def combine_platform_reports(expected_revision, linux_path=None, macos_path=None, pr_head_sha=None, event=None):
    """Combine Linux and macOS platform reports for one revision."""
    if not valid_sha(expected_revision):
        raise ValueError(f"invalid revision SHA: {expected_revision!r}")

    platforms = {
        "linux": _load_and_verify_platform_report("linux", linux_path, expected_revision),
        "macos": _load_and_verify_platform_report("macos", macos_path, expected_revision),
    }
    outcomes = [platforms[k]["outcome"] for k in VALID_OS]
    if any(o not in ("passed", "untested") for o in outcomes):
        overall = "failed"
    elif any(o == "untested" for o in outcomes):
        overall = "untested"
    else:
        overall = "passed"

    ci_context = {}
    if pr_head_sha:
        if not valid_sha(pr_head_sha):
            raise ValueError(f"invalid PR head SHA: {pr_head_sha!r}")
        ci_context["pr_head_sha"] = pr_head_sha
    if event:
        ci_context["event"] = event

    return {
        "schema": SCHEMA_VERSION,
        "report_type": "combined_report",
        "revision": expected_revision,
        "outcome": overall,
        "ci_context": ci_context,
        "known_limits": [
            {"os": k[0], "check": k[1], "case_id": k[2], "reason": v}
            for k, v in sorted(KNOWN_LIMITS.items())
        ],
        "platforms": platforms,
    }


def _write_json(path, payload):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def cmd_build(args):
    out_path = Path(args.out)
    out_path.unlink(missing_ok=True)
    try:
        report = build_platform_report(args.os, args.revision, args.in_dir, baseline_path=args.baseline)
    except ValueError as exc:
        print(f"platform_report: {exc}", file=sys.stderr)
        return 2
    _write_json(out_path, report)
    print(f"platform_report: {args.os} {report['outcome']} ({args.revision[:12]}) -> {out_path}")
    return 0


def cmd_combine(args):
    out_path = Path(args.out)
    out_path.unlink(missing_ok=True)
    summary_path = Path(args.summary) if args.summary else out_path.with_suffix(".md")
    summary_path.unlink(missing_ok=True)
    try:
        combined = combine_platform_reports(
            args.revision,
            linux_path=args.linux,
            macos_path=args.macos,
            pr_head_sha=args.pr_head_sha,
            event=args.event,
        )
    except ValueError as exc:
        print(f"platform_report: {exc}", file=sys.stderr)
        return 2
    _write_json(out_path, combined)
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(ev.render_markdown_summary(combined, MANDATORY_CHECKS), encoding="utf-8")
    linux_out = combined["platforms"]["linux"]["outcome"]
    macos_out = combined["platforms"]["macos"]["outcome"]
    print(
        f"platform_report: combined {combined['outcome']} "
        f"(linux={linux_out}, macos={macos_out}, rev={args.revision[:12]}) -> {out_path}"
    )
    return 0


def main(argv=None):
    common.exit_on_signals()
    parser = argparse.ArgumentParser(prog="platform_report.py", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    b = sub.add_parser("build", help="build one OS platform report from raw check reports")
    b.add_argument("--os", required=True, choices=VALID_OS, help="target OS: linux or macos")
    b.add_argument("--revision", required=True, help="40-hex git commit SHA")
    b.add_argument("--in", dest="in_dir", required=True, help="directory containing check JSON reports")
    b.add_argument("--out", required=True, help="output platform report JSON path")
    b.add_argument("--baseline", help="optional baseline.json path override (still validated for revision and OS)")
    b.set_defaults(func=cmd_build)

    c = sub.add_parser("combine", help="combine Linux and macOS platform reports and write Markdown summary")
    c.add_argument("--revision", required=True, help="40-hex git commit SHA")
    c.add_argument("--linux", help="Linux platform report JSON path (omit or absent -> runner absent)")
    c.add_argument("--macos", help="macOS platform report JSON path (omit or absent -> runner absent)")
    c.add_argument("--out", required=True, help="output combined report JSON path")
    c.add_argument("--summary", help="output Markdown summary path (default: <out>.md)")
    c.add_argument("--pr-head-sha", help="optional PR head SHA recorded as extra metadata")
    c.add_argument("--event", help="optional CI event name recorded as extra metadata")
    c.set_defaults(func=cmd_combine)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
