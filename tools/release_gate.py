#!/usr/bin/env python3
"""Offline release simulation gate (E00-S9, E00-REQ-28, E00-REQ-29).

Subcommands:
  simulate   --report FILE --revision SHA --issues FILE [--json-out FILE]
  ci-verdict --report FILE --revision SHA --issues FILE [--allow-smoke-baseline] [--json-out FILE]

Reads only local JSON files. Contains no network code, no subprocess calls,
no credentials or tokens, and no publish or tagging step.

`simulate` refuses (exits 1, printing one line per blocking reason) unless
both Linux and macOS are fully `passed` for the exact revision and there are
no open critical issues without the `mitigated` label. When everything is
proven, it prints "simulation only: nothing was published" and exits 0.

`ci-verdict` applies the CI policy over the exact same simulation reasons:
documented runner limits (platform_report.KNOWN_LIMITS) and, when enabled,
clean smoke baselines are reported as expected simulation refusals without
turning the CI job red; every other refusal reason exits 1.
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import common  # noqa: E402
import platform_report as pr  # noqa: E402
import report_summary as rs  # noqa: E402

SIMULATION_OK_LINE = "simulation only: nothing was published"
ISSUE_LIST_LIMIT = 1000


def _reason(kind, message, *, expected_in_ci=False, **meta):
    item = {"kind": kind, "message": message, "expected_in_ci": expected_in_ci}
    item.update(meta)
    return item


def _check_issues(issues_path, *, event=None):
    """Validate local issues JSON exported by `gh issue list` and find open unmitigated critical issues."""
    path = Path(issues_path)
    if not path.is_file():
        return [_reason("issues_unreadable", "issue list file is missing")]
    try:
        raw = path.read_text(encoding="utf-8")
        if not raw.strip():
            return [_reason("issues_unreadable", "issue list file is empty")]
        data = json.loads(raw)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return [_reason("issues_unreadable", f"issue list is unreadable: {type(exc).__name__}")]

    if not isinstance(data, list):
        return [_reason("issues_malformed", "issue list must be a JSON array")]

    reasons = []
    if len(data) >= ISSUE_LIST_LIMIT:
        reasons.append(
            _reason(
                "issues_truncated",
                f"issue list has {len(data)} entries (limit {ISSUE_LIST_LIMIT}): issue list may be truncated",
            )
        )
    for idx, item in enumerate(data):
        if not isinstance(item, dict):
            reasons.append(_reason("issues_malformed", f"issue entry at index {idx} is not an object"))
            continue
        number = item.get("number")
        if type(number) is not int or number <= 0:
            reasons.append(_reason("issues_malformed", f"issue entry at index {idx} has invalid number"))
            continue
        state = item.get("state")
        if not isinstance(state, str) or state.strip().upper() not in ("OPEN", "CLOSED"):
            reasons.append(_reason("issues_malformed", f"issue #{number} has invalid state {state!r}"))
            continue
        raw_labels = item.get("labels")
        if not isinstance(raw_labels, list):
            reasons.append(_reason("issues_malformed", f"issue #{number} has non-list labels"))
            continue
        labels = set()
        bad_label = False
        for lbl in raw_labels:
            if isinstance(lbl, str):
                labels.add(lbl.strip().lower())
            elif isinstance(lbl, dict) and isinstance(lbl.get("name"), str):
                labels.add(lbl["name"].strip().lower())
            else:
                bad_label = True
                break
        if bad_label:
            reasons.append(_reason("issues_malformed", f"issue #{number} has malformed label entry"))
            continue
        if state.strip().upper() == "OPEN" and "critical" in labels and "mitigated" not in labels:
            reasons.append(
                _reason(
                    "critical_issue",
                    f"open critical issue #{number} is unresolved (missing label mitigated)",
                    expected_in_ci=(event == "pull_request"),
                    issue_number=number,
                )
            )
    return reasons


def _check_ids_on_entry(os_name, check_name, entry, *, smoke_baseline=False, expected_table=None):
    """Verify combined-report case_ids and not_applicable_cases against tools/expected_cases.json."""
    if check_name == "toolchain":
        return None
    na_ids = [x["id"] for x in entry["not_applicable_cases"]]
    return pr.expected_case_ids_problem(
        os_name, check_name, entry["case_ids"], na_ids, smoke_baseline=smoke_baseline, expected_table=expected_table
    )


def _check_one_platform(os_name, plat, expected_revision, allow_smoke_baseline, expected_table):
    reasons = []
    if not isinstance(plat, dict):
        return [_reason("platform_absent", f"{os_name}: platform entry missing", os=os_name)]

    if plat.get("os") != os_name:
        return [_reason("platform_mismatch", f"{os_name}: platform entry os is {plat.get('os')!r}, expected {os_name!r}", os=os_name)]

    if plat.get("present") is False:
        why = plat.get("reason") or "runner absent"
        out = [_reason("platform_absent", f"{os_name}: {why}", os=os_name)]
        if plat.get("outcome") != "untested":
            out.append(
                _reason(
                    "platform_outcome_mismatch",
                    f"{os_name}: absent platform outcome {plat.get('outcome')!r} != 'untested'",
                    os=os_name,
                )
            )
        return out

    want_plat_os = pr.EXPECTED_PLATFORM_OS[os_name]
    pinfo = plat.get("platform")
    if pinfo is None and plat.get("outcome") != "passed":
        why = plat.get("reason")
        if isinstance(why, str) and why.strip():
            return [_reason("platform_not_passed", f"{os_name}: {why}", os=os_name)]
    if not isinstance(pinfo, dict) or pinfo.get("os") != want_plat_os:
        got_os = pinfo.get("os") if isinstance(pinfo, dict) else None
        return [_reason("platform_mismatch", f"{os_name}: platform.os is {got_os!r}, expected {want_plat_os!r}", os=os_name)]

    plat_rev = plat.get("revision")
    if plat_rev != expected_revision:
        return [
            _reason(
                "revision_mismatch",
                f"{os_name}: platform report revision {plat_rev!r} != expected {expected_revision!r}",
                os=os_name,
            )
        ]

    checks = plat.get("checks")
    if not isinstance(checks, dict):
        return [_reason("report_malformed", f"{os_name}: missing checks map", os=os_name)]

    for name in pr.MANDATORY_CHECKS:
        c = checks.get(name)
        if not isinstance(c, dict):
            reasons.append(_reason("check_missing", f"{os_name}/{name}: missing from platform report", os=os_name, check=name))
            continue

        outcome = c.get("outcome")
        if not isinstance(outcome, str) or outcome not in pr.VALID_REPORT_OUTCOMES:
            reasons.append(
                _reason("check_invalid", f"{os_name}/{name}: invalid outcome {outcome!r}", os=os_name, check=name)
            )
            continue

        counts_err = pr.check_entry_counts_problem(name, c)
        if counts_err:
            reasons.append(
                _reason(
                    "check_contradictory",
                    f"{os_name}/{name}: invalid case counts ({counts_err})",
                    os=os_name,
                    check=name,
                )
            )
            continue

        if outcome == "passed":
            ids_err = _check_ids_on_entry(os_name, name, c, smoke_baseline=False, expected_table=expected_table)
            c_plat = c.get("platform")
            if (
                c.get("present") is not True
                or c.get("revision") != expected_revision
                or not isinstance(c_plat, dict)
                or c_plat.get("os") != want_plat_os
            ):
                reasons.append(
                    _reason(
                        "check_contradictory",
                        f"{os_name}/{name}: claims passed with contradictory metadata or cases",
                        os=os_name,
                        check=name,
                    )
                )
            elif ids_err:
                reasons.append(
                    _reason(
                        "check_contradictory",
                        f"{os_name}/{name}: claims passed with {ids_err}",
                        os=os_name,
                        check=name,
                    )
                )
            elif name in ("baseline", "png") and c.get("stats_verified") is not True:
                reasons.append(
                    _reason(
                        "check_contradictory",
                        f"{os_name}/{name}: claims passed without verified statistics",
                        os=os_name,
                        check=name,
                    )
                )
            continue

        if outcome == "failed":
            failed_ids = [fc.get("id") for fc in (c.get("failed_cases") or []) if isinstance(fc, dict) and fc.get("id")]
            detail = c.get("reason") or (", ".join(failed_ids[:5]) if failed_ids else "failed")
            reasons.append(
                _reason(
                    "check_failed",
                    f"{os_name}/{name}: failed ({detail})",
                    os=os_name,
                    check=name,
                    case_ids=failed_ids,
                )
            )
            continue

        if outcome == "untested":
            if c.get("present") is True and c.get("revision") == expected_revision:
                c_plat = c.get("platform")
                if not isinstance(c_plat, dict) or c_plat.get("os") != want_plat_os:
                    got_os = c_plat.get("os") if isinstance(c_plat, dict) else None
                    reasons.append(
                        _reason(
                            "check_contradictory",
                            f"{os_name}/{name}: untested check has platform.os {got_os!r}, expected {want_plat_os!r}",
                            os=os_name,
                            check=name,
                        )
                    )
                    continue
            counts = c.get("case_counts") if isinstance(c.get("case_counts"), dict) else {}
            untested_cases = c.get("untested_cases") if isinstance(c.get("untested_cases"), list) else []
            failed_cases = c.get("failed_cases") if isinstance(c.get("failed_cases"), list) else []

            # Clean smoke baseline on the expected revision with verified stats.
            untested_ids = [u.get("id") for u in untested_cases if isinstance(u, dict)]
            if (
                name == "baseline"
                and c.get("present") is True
                and c.get("revision") == expected_revision
                and c.get("stats_verified") is True
                and c.get("smoke_only") is True
                and not failed_cases
                and untested_ids == [pr.SMOKE_CASE_ID]
            ):
                ids_err = _check_ids_on_entry(os_name, name, c, smoke_baseline=True, expected_table=expected_table)
                if ids_err:
                    reasons.append(
                        _reason(
                            "check_contradictory",
                            f"{os_name}/{name}: claims smoke baseline with {ids_err}",
                            os=os_name,
                            check=name,
                        )
                    )
                    continue
                reasons.append(
                    _reason(
                        "baseline_smoke",
                        f"{os_name}/baseline: smoke run, not a baseline",
                        expected_in_ci=bool(allow_smoke_baseline),
                        os=os_name,
                        check=name,
                    )
                )
                continue

            if c.get("present") is True and c.get("revision") == expected_revision and not failed_cases and untested_cases:
                all_known = all(
                    isinstance(u, dict) and isinstance(u.get("id"), str) and pr.is_known_limit(os_name, name, u["id"])
                    for u in untested_cases
                )
                if all_known:
                    ids_err = _check_ids_on_entry(os_name, name, c, smoke_baseline=False, expected_table=expected_table)
                    if ids_err:
                        reasons.append(
                            _reason(
                                "check_contradictory",
                                f"{os_name}/{name}: claims known-limit untested with {ids_err}",
                                os=os_name,
                                check=name,
                            )
                        )
                        continue
                for u in untested_cases:
                    if not isinstance(u, dict) or not isinstance(u.get("id"), str):
                        reasons.append(
                            _reason("check_untested", f"{os_name}/{name}: malformed untested case", os=os_name, check=name)
                        )
                        continue
                    cid = u["id"]
                    if pr.is_known_limit(os_name, name, cid):
                        reasons.append(
                            _reason(
                                "known_limit",
                                f"{os_name}/{name}/{cid}: known limit ({pr.KNOWN_LIMITS[(os_name, name, cid)]})",
                                expected_in_ci=True,
                                os=os_name,
                                check=name,
                                case_id=cid,
                            )
                        )
                    else:
                        why = u.get("reason") or "untested"
                        reasons.append(
                            _reason(
                                "check_untested",
                                f"{os_name}/{name}/{cid}: untested ({why})",
                                os=os_name,
                                check=name,
                                case_id=cid,
                            )
                        )
                continue

            why = c.get("reason") or "untested"
            reasons.append(_reason("check_untested", f"{os_name}/{name}: {why}", os=os_name, check=name))
            continue

    if all(isinstance(checks.get(name), dict) for name in pr.MANDATORY_CHECKS):
        recomputed_plat = pr.compute_platform_outcome(checks)
        if plat.get("outcome") != recomputed_plat:
            reasons.append(
                _reason(
                    "platform_outcome_mismatch",
                    f"{os_name}: platform outcome {plat.get('outcome')!r} != recomputed {recomputed_plat!r}",
                    os=os_name,
                )
            )
    elif not isinstance(plat.get("outcome"), str) or plat.get("outcome") not in pr.VALID_REPORT_OUTCOMES:
        reasons.append(
            _reason(
                "platform_outcome_mismatch",
                f"{os_name}: invalid platform outcome {plat.get('outcome')!r}",
                os=os_name,
            )
        )
    return reasons


def _recomputed_platform_outcome(plat):
    if not isinstance(plat, dict):
        return "untested"
    if plat.get("present") is False:
        return "untested"
    checks = plat.get("checks")
    if isinstance(checks, dict) and all(isinstance(checks.get(n), dict) for n in pr.MANDATORY_CHECKS):
        return pr.compute_platform_outcome(checks)
    po = plat.get("outcome")
    if isinstance(po, str) and po in pr.VALID_REPORT_OUTCOMES:
        return po
    return "failed"


def evaluate(
    report_path,
    expected_revision,
    issues_path,
    *,
    allow_smoke_baseline=False,
    platform_jobs_result=None,
    event=None,
):
    """Evaluate release gate rules offline. Returns a structured verdict dict."""
    reasons = []
    if not pr.valid_sha(expected_revision):
        reasons.append(_reason("invalid_revision", f"expected revision is not a 40-hex SHA: {expected_revision!r}"))

    if platform_jobs_result is None:
        reasons.append(
            _reason("platform_jobs_not_successful", "platform jobs result not provided (expected 'success')")
        )
    elif platform_jobs_result != "success":
        reasons.append(
            _reason(
                "platform_jobs_not_successful",
                f"platform jobs ended with {platform_jobs_result!r}, expected 'success'",
            )
        )

    expected_table = None
    try:
        expected_table = pr.load_expected_cases()
    except pr.ExpectedCasesError as exc:
        reasons.append(_reason("expected_cases_unreadable", f"expected cases table unreadable: {exc}"))

    rpath = Path(report_path)
    report = None
    report_loaded = False
    if not rpath.is_file():
        reasons.append(_reason("report_unreadable", "combined report file is missing"))
    else:
        try:
            report = json.loads(rpath.read_text(encoding="utf-8"))
            report_loaded = True
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            reasons.append(_reason("report_unreadable", f"combined report is unreadable: {type(exc).__name__}"))

    if report_loaded:
        if not isinstance(report, dict):
            reasons.append(_reason("report_malformed", "combined report root is not a JSON object"))
        elif type(report.get("schema")) is not int or report["schema"] != pr.SCHEMA_VERSION:
            reasons.append(_reason("report_malformed", f"unexpected combined report schema: {report.get('schema')!r}"))
        elif report.get("report_type") != "combined_report":
            reasons.append(_reason("report_malformed", f"unexpected report_type: {report.get('report_type')!r}"))
        else:
            rep_rev = report.get("revision")
            if rep_rev != expected_revision:
                reasons.append(
                    _reason(
                        "revision_mismatch",
                        f"report revision {rep_rev!r} does not match expected {expected_revision!r}",
                    )
                )
            rep_jobs_res = report.get("platform_jobs_result")
            if platform_jobs_result == "success" and rep_jobs_res is not None and rep_jobs_res != "success":
                reasons.append(
                    _reason(
                        "platform_jobs_not_successful",
                        f"combined report records platform_jobs_result={rep_jobs_res!r}, expected 'success'",
                    )
                )
            platforms = report.get("platforms")
            if not isinstance(platforms, dict):
                reasons.append(_reason("report_malformed", "combined report missing platforms map"))
            else:
                if expected_table is not None:
                    for os_name in pr.VALID_OS:
                        reasons.extend(
                            _check_one_platform(
                                os_name,
                                platforms.get(os_name),
                                expected_revision,
                                allow_smoke_baseline,
                                expected_table,
                            )
                        )
                expected_combined = pr.compute_combined_outcome(
                    [_recomputed_platform_outcome(platforms.get(os_name)) for os_name in pr.VALID_OS]
                )
                if report.get("outcome") != expected_combined:
                    reasons.append(
                        _reason(
                            "report_outcome_mismatch",
                            f"combined report outcome {report.get('outcome')!r} != recomputed {expected_combined!r}",
                        )
                    )

    reasons.extend(_check_issues(issues_path, event=event))

    allowed = len(reasons) == 0
    expected_reasons = [r for r in reasons if r["expected_in_ci"]]
    unexpected_reasons = [r for r in reasons if not r["expected_in_ci"]]
    return {
        "schema": pr.SCHEMA_VERSION,
        "revision": expected_revision,
        "published": False,
        "allowed": allowed,
        "message": SIMULATION_OK_LINE if allowed else f"blocked ({len(reasons)} reason(s))",
        "blocking_reasons": reasons,
        "expected_in_ci_reasons": expected_reasons,
        "unexpected_reasons": unexpected_reasons,
    }


def _write_json(path, payload):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def cmd_simulate(args):
    if args.json_out:
        Path(args.json_out).unlink(missing_ok=True)
    verdict = evaluate(
        args.report,
        args.revision,
        args.issues,
        allow_smoke_baseline=False,
        platform_jobs_result=args.platform_jobs_result,
    )
    if args.json_out:
        _write_json(args.json_out, verdict)
    if verdict["allowed"]:
        print(SIMULATION_OK_LINE)
        return 0
    for item in verdict["blocking_reasons"]:
        kind = rs.sanitize_markdown_text(item["kind"])
        msg = rs.sanitize_markdown_text(item["message"])
        print(f"BLOCKED [{kind}]: {msg}")
    return 1


def cmd_ci_verdict(args):
    if args.json_out:
        Path(args.json_out).unlink(missing_ok=True)
    verdict = evaluate(
        args.report,
        args.revision,
        args.issues,
        allow_smoke_baseline=bool(args.allow_smoke_baseline),
        platform_jobs_result=args.platform_jobs_result,
        event=args.event,
    )
    if args.json_out:
        _write_json(args.json_out, verdict)

    if verdict["allowed"]:
        print(SIMULATION_OK_LINE)
        return 0

    for item in verdict["expected_in_ci_reasons"]:
        kind = rs.sanitize_markdown_text(item["kind"])
        msg = rs.sanitize_markdown_text(item["message"])
        print(f"EXPECTED_SIMULATION_REFUSAL [{kind}]: {msg}")
    for item in verdict["unexpected_reasons"]:
        kind = rs.sanitize_markdown_text(item["kind"])
        msg = rs.sanitize_markdown_text(item["message"])
        line = f"UNEXPECTED_REFUSAL [{kind}]: {msg}"
        print(line)
        print(line, file=sys.stderr)

    return 0 if not verdict["unexpected_reasons"] else 1


def main(argv=None):
    common.exit_on_signals()
    parser = argparse.ArgumentParser(prog="release_gate.py", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    sim = sub.add_parser("simulate", help="strict release simulation (blocks on any unproven check or critical issue)")
    sim.add_argument("--report", required=True, help="combined report JSON path")
    sim.add_argument("--revision", required=True, help="expected 40-hex git commit SHA")
    sim.add_argument("--issues", required=True, help="local JSON file saved from gh issue list")
    sim.add_argument("--platform-jobs-result", help="needs.toolchain.result from CI (must be 'success')")
    sim.add_argument("--json-out", help="optional JSON output path")
    sim.set_defaults(func=cmd_simulate)

    ci = sub.add_parser("ci-verdict", help="CI check that fails only on unexpected refusal reasons")
    ci.add_argument("--report", required=True, help="combined report JSON path")
    ci.add_argument("--revision", required=True, help="expected 40-hex git commit SHA")
    ci.add_argument("--issues", required=True, help="local JSON file saved from gh issue list")
    ci.add_argument("--platform-jobs-result", help="needs.toolchain.result from CI (must be 'success')")
    ci.add_argument("--event", help="CI event name (pull_request treats open critical_issue as expected)")
    ci.add_argument("--allow-smoke-baseline", action="store_true", help="treat a clean smoke baseline as expected in CI")
    ci.add_argument("--json-out", help="optional JSON output path")
    ci.set_defaults(func=cmd_ci_verdict)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
