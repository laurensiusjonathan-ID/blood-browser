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
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import common  # noqa: E402
import report_evidence as ev  # noqa: E402
import report_summary as rs  # noqa: E402
from report_validate import (  # noqa: E402, F401
    EXPECTED_CASES_PATH,
    EXPECTED_PLATFORM_OS,
    EXPECTED_TOOLCHAIN_OUTPUT,
    ExpectedCasesError,
    HEX64_RE,
    KNOWN_LIMITS,
    MANDATORY_CHECKS,
    SCHEMA_VERSION,
    SHA_RE,
    SMOKE_CASE_ID,
    VALID_CASE_OUTCOMES,
    VALID_OS,
    VALID_REPORT_OUTCOMES,
    compute_platform_outcome,
    expected_case_ids_problem,
    is_known_limit,
    load_expected_cases,
    platform_reason as _platform_reason,
    valid_sha,
    validate_check,
)


def build_platform_report(target_os, expected_revision, in_dir, baseline_path=None):
    """Build one OS platform report dict from the check reports in in_dir."""
    if target_os not in VALID_OS:
        raise ValueError(f"unsupported os: {target_os!r}")
    if not valid_sha(expected_revision):
        raise ValueError(f"invalid revision SHA: {expected_revision!r}")
    expected_table = load_expected_cases()

    in_dir = Path(in_dir)
    checks = {}
    valid_reports = {}
    detected_platform = None

    for name in MANDATORY_CHECKS:
        report_path = Path(baseline_path) if (name == "baseline" and baseline_path) else (in_dir / f"{name}.json")
        entry, parsed = validate_check(
            name, report_path, target_os, expected_revision, expected_table=expected_table
        )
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


def _absent_platform(os_name, expected_revision, platform_jobs_result=None):
    if isinstance(platform_jobs_result, str) and platform_jobs_result and platform_jobs_result != "success":
        reason = f"no report uploaded (platform jobs ended: {platform_jobs_result})"
    else:
        reason = "runner absent"
    return {
        "schema": SCHEMA_VERSION,
        "report_type": "platform_report",
        "os": os_name,
        "revision": expected_revision,
        "platform": None,
        "present": False,
        "outcome": "untested",
        "reason": reason,
        "mandatory_checks": list(MANDATORY_CHECKS),
        "checks": {},
        "evidence": {},
    }


def _load_and_verify_platform_report(os_name, path, expected_revision, expected_table, platform_jobs_result=None):
    if path is None or not Path(path).is_file():
        return _absent_platform(os_name, expected_revision, platform_jobs_result=platform_jobs_result)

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
            case_ids = c.get("case_ids")
            na_ids = [
                na.get("id") for na in (c.get("not_applicable_cases") or [])
                if isinstance(na, dict) and isinstance(na.get("id"), str)
            ]
            if name != "toolchain" and (not isinstance(case_ids, list) or len(case_ids) != counts.get("total")):
                return fail(f"check {name} claims passed with mismatched case_ids and case_counts.total")
            ids_err = expected_case_ids_problem(
                os_name, name, case_ids, na_ids, smoke_baseline=False, expected_table=expected_table
            )
            if ids_err:
                return fail(f"check {name} claims passed with {ids_err}")

    recomputed = compute_platform_outcome(checks)
    if data.get("outcome") != recomputed:
        return fail(
            f"contradictory platform outcome: reported {data.get('outcome')!r}, checks evaluate to {recomputed!r}",
            checks=checks,
        )
    return data


def combine_platform_reports(
    expected_revision,
    linux_path=None,
    macos_path=None,
    pr_head_sha=None,
    event=None,
    platform_jobs_result=None,
):
    """Combine Linux and macOS platform reports for one revision."""
    if not valid_sha(expected_revision):
        raise ValueError(f"invalid revision SHA: {expected_revision!r}")
    expected_table = load_expected_cases()

    platforms = {
        "linux": _load_and_verify_platform_report(
            "linux", linux_path, expected_revision, expected_table, platform_jobs_result=platform_jobs_result
        ),
        "macos": _load_and_verify_platform_report(
            "macos", macos_path, expected_revision, expected_table, platform_jobs_result=platform_jobs_result
        ),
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
        "platform_jobs_result": platform_jobs_result,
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
            platform_jobs_result=args.platform_jobs_result,
        )
    except ValueError as exc:
        print(f"platform_report: {exc}", file=sys.stderr)
        return 2
    _write_json(out_path, combined)
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(rs.render_markdown_summary(combined, MANDATORY_CHECKS), encoding="utf-8")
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
    c.add_argument("--platform-jobs-result", help="needs.toolchain.result from CI (e.g. success, failure)")
    c.set_defaults(func=cmd_combine)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
