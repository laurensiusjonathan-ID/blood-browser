"""Validation helpers and per-check verification for platform reports (E00-S9).

Pure module moved out of tools/platform_report.py. Standard library only;
no network calls, no subprocesses.
"""

import json
import re
from pathlib import Path

import baseline_stats as bs
import common
import document_checks
import report_baseline as rb
import report_evidence as ev
import shell_checks

SCHEMA_VERSION = 1
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

MANDATORY_CHECKS = (
    "toolchain",
    "verify",
    "depgraph",
    "pattern",
    "png",
    "ipc",
    "sandbox",
    "document",
    "window",
    "frame",
    "shell",
    "baseline",
    "ci_steps",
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
EXPECTED_CASES_PATH = Path(__file__).resolve().parent / "expected_cases.json"


class ExpectedCasesError(ValueError):
    """Raised when tools/expected_cases.json is missing or malformed."""


def is_known_limit(os_name, check_name, case_id):
    return isinstance(case_id, str) and (os_name, check_name, case_id) in KNOWN_LIMITS


def load_expected_cases(path=None):
    """Load and validate tools/expected_cases.json; never returns an empty fallback."""
    target = Path(path) if path is not None else EXPECTED_CASES_PATH
    try:
        raw = target.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise ExpectedCasesError(f"cannot read expected cases file: {type(exc).__name__}") from None

    if not isinstance(data, dict):
        raise ExpectedCasesError("expected cases root must be a JSON object")
    schema = data.get("schema")
    if type(schema) is not int or schema != SCHEMA_VERSION:
        raise ExpectedCasesError(f"unexpected expected_cases schema: {schema!r}")

    case_checks = [c for c in MANDATORY_CHECKS if c != "toolchain"]
    table = {}
    for os_name in VALID_OS:
        os_block = data.get(os_name)
        if not isinstance(os_block, dict):
            raise ExpectedCasesError(f"expected_cases missing OS section {os_name!r}")
        table[os_name] = {}
        for chk in case_checks:
            spec = os_block.get(chk)
            if not isinstance(spec, dict):
                raise ExpectedCasesError(f"expected_cases missing {os_name}/{chk}")
            ids = spec.get("ids")
            na_allowed = spec.get("not_applicable_allowed")
            if (
                not isinstance(ids, list)
                or not ids
                or any(not isinstance(i, str) or not i.strip() for i in ids)
                or len(set(ids)) != len(ids)
            ):
                raise ExpectedCasesError(f"expected_cases {os_name}/{chk} ids must be a non-empty list of unique strings")
            if (
                not isinstance(na_allowed, list)
                or any(not isinstance(i, str) or not i.strip() for i in na_allowed)
                or len(set(na_allowed)) != len(na_allowed)
                or not set(na_allowed).issubset(ids)
            ):
                raise ExpectedCasesError(
                    f"expected_cases {os_name}/{chk} not_applicable_allowed must be unique strings within ids"
                )
            entry_spec = {"ids": list(ids), "not_applicable_allowed": list(na_allowed)}
            if chk == "frame":
                pdr = spec.get("pixel_data_required")
                if (
                    not isinstance(pdr, list)
                    or not pdr
                    or any(not isinstance(i, str) or not i.strip() for i in pdr)
                    or len(set(pdr)) != len(pdr)
                    or not set(pdr).issubset(ids)
                ):
                    raise ExpectedCasesError(
                        f"expected_cases {os_name}/frame pixel_data_required must be a non-empty list of unique strings within ids"
                    )
                entry_spec["pixel_data_required"] = list(pdr)
            table[os_name][chk] = entry_spec
    return table


def expected_case_ids_problem(
    os_name,
    check_name,
    case_ids,
    not_applicable_ids=(),
    *,
    smoke_baseline=False,
    expected_table=None,
):
    """Validate observed case IDs and not_applicable IDs against tools/expected_cases.json."""
    if check_name == "toolchain":
        return None
    table = expected_table if expected_table is not None else load_expected_cases()
    if os_name not in table or check_name not in table[os_name]:
        raise ExpectedCasesError(f"no expected cases entry for {os_name}/{check_name}")
    if not isinstance(case_ids, list) or any(not isinstance(i, str) or not i.strip() for i in case_ids):
        return "missing or malformed case_ids list"
    if not isinstance(not_applicable_ids, (list, tuple, set)) or any(
        not isinstance(i, str) for i in not_applicable_ids
    ):
        return "malformed not_applicable_cases list"

    seen = set()
    for cid in case_ids:
        if cid in seen:
            return f"duplicate case id: {cid}"
        seen.add(cid)

    spec = table[os_name][check_name]
    want = set(spec["ids"])
    if check_name == "baseline" and smoke_baseline:
        want.add(SMOKE_CASE_ID)
    allowed_na = set(spec["not_applicable_allowed"])

    parts = []
    missing = sorted(want - seen)
    if missing:
        parts.append(f"missing cases: {', '.join(missing)}")
    unlisted = sorted(seen - want)
    if unlisted:
        parts.append(f"unlisted cases: {', '.join(unlisted)}; add them to tools/expected_cases.json")
    bad_na = sorted(set(not_applicable_ids) - allowed_na)
    if bad_na:
        parts.append(f"not_applicable not allowed: {', '.join(bad_na)}")
    return "; ".join(parts) if parts else None


def valid_sha(value):
    return isinstance(value, str) and bool(SHA_RE.fullmatch(value))


COUNT_FIELDS = ("total", "passed", "failed", "untested", "not_applicable", "other")
COUNT_PARTS = ("passed", "failed", "untested", "not_applicable", "other")


def _nonneg_int(value):
    return type(value) is int and value >= 0


def _extract_case_list_ids(items, label):
    if not isinstance(items, list):
        return None, f"{label} must be a list"
    ids = []
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str) or not item["id"].strip():
            return None, f"{label} contains malformed case entry"
        ids.append(item["id"])
    return ids, None


def check_entry_counts_problem(check_name, entry):
    """Validate case_counts, case_ids and listed cases on one check entry."""
    counts = entry.get("case_counts")
    if not isinstance(counts, dict):
        return "missing or malformed case_counts"
    for key in COUNT_FIELDS:
        if key not in counts or not _nonneg_int(counts[key]):
            return f"case_counts.{key} must be a non-negative integer"

    total = counts["total"]
    part_sum = sum(counts[k] for k in COUNT_PARTS)
    if part_sum != total:
        return f"case_counts sum ({part_sum}) != total ({total})"

    case_ids = entry.get("case_ids")
    if not isinstance(case_ids, list) or any(not isinstance(i, str) or not i.strip() for i in case_ids):
        return "missing or malformed case_ids"
    if len(case_ids) != total:
        return f"case_ids length ({len(case_ids)}) != case_counts.total ({total})"

    failed_ids, err = _extract_case_list_ids(entry.get("failed_cases"), "failed_cases")
    if err:
        return err
    untested_ids, err = _extract_case_list_ids(entry.get("untested_cases"), "untested_cases")
    if err:
        return err
    na_ids, err = _extract_case_list_ids(entry.get("not_applicable_cases"), "not_applicable_cases")
    if err:
        return err

    outcome = entry.get("outcome")
    toolchain_no_cases = check_name == "toolchain" and total == 0 and not case_ids
    if len(untested_ids) != counts["untested"]:
        return f"untested_cases length ({len(untested_ids)}) != case_counts.untested ({counts['untested']})"
    if len(na_ids) != counts["not_applicable"]:
        return f"not_applicable_cases length ({len(na_ids)}) != case_counts.not_applicable ({counts['not_applicable']})"

    case_id_set = set(case_ids)
    if any(cid not in case_id_set for cid in untested_ids):
        return "untested_cases contains id not in case_ids"
    if any(cid not in case_id_set for cid in na_ids):
        return "not_applicable_cases contains id not in case_ids"

    if outcome == "failed":
        if not toolchain_no_cases:
            in_cases_failed = [cid for cid in failed_ids if cid in case_id_set]
            expected_failed = counts["failed"] + counts["other"]
            if len(in_cases_failed) != expected_failed:
                return f"failed_cases matching case_ids ({len(in_cases_failed)}) != case_counts.failed + other ({expected_failed})"
    else:
        if counts["failed"] != 0 or counts["other"] != 0 or failed_ids:
            return f"outcome {outcome!r} cannot have failed/other cases"
        if set(untested_ids) & set(na_ids):
            return "untested_cases and not_applicable_cases overlap"

    if outcome == "passed":
        if counts["untested"] != 0 or untested_ids:
            return "passed check cannot have untested cases"
        if not toolchain_no_cases and counts["passed"] < 1:
            return "passed check must have at least one passed case"
    return None


def _case_reason(case):
    obs = case.get("observed")
    if isinstance(obs, dict):
        for key in ("untested_reason", "reason", "error"):
            val = obs.get(key)
            if isinstance(val, str) and val.strip():
                errclass = obs.get("error_class") if key == "error" else None
                if isinstance(errclass, str) and errclass.strip():
                    return f"{val.strip()} {errclass.strip()}"[:300]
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
        "case_ids": [],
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


def validate_check(check_name, path, target_os, expected_revision, *, expected_table=None):
    """Validate one mandatory check report. Returns (entry_dict, valid_report_or_None)."""
    try:
        return _validate_check_inner(
            check_name, path, target_os, expected_revision, expected_table=expected_table
        )
    except ExpectedCasesError:
        raise
    except Exception as exc:
        msg = f"internal error: {type(exc).__name__}"
        entry = _base_entry(check_name, Path(path).is_file(), "failed", msg)
        entry["failed_cases"].append({
            "id": f"{check_name}-internal-error",
            "requirement": None,
            "reason": msg,
        })
        return entry, None


def _validate_check_inner(check_name, path, target_os, expected_revision, *, expected_table=None):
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
    if not isinstance(reported, str) or reported not in VALID_REPORT_OUTCOMES:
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
    ordered_ids = []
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
            entry["case_counts"] = _empty_counts()
            entry["case_ids"] = []
            entry["failed_cases"] = []
            entry["untested_cases"] = []
            entry["not_applicable_cases"] = []
            return entry, None
        cid = case["id"]
        if cid in seen_ids and dup_id is None:
            dup_id = cid
        seen_ids.add(cid)
        ordered_ids.append(cid)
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
    entry["case_ids"] = ordered_ids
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

    # Reject missing, unlisted or disallowed not_applicable cases unless the probe
    # already failed or hit an unexpected untested case.
    na_ids = [c["id"] for c in entry["not_applicable_cases"]]
    if entry["outcome"] == "passed":
        ids_err = expected_case_ids_problem(
            target_os, check_name, ordered_ids, na_ids, smoke_baseline=False, expected_table=expected_table
        )
    elif entry["outcome"] == "untested":
        has_unexpected = any(
            not u.get("known_limit") and not (check_name == "baseline" and u.get("id") == SMOKE_CASE_ID)
            for u in entry["untested_cases"]
        )
        if has_unexpected:
            ids_err = None
        else:
            is_smoke = check_name == "baseline" and any(u.get("id") == SMOKE_CASE_ID for u in entry["untested_cases"])
            ids_err = expected_case_ids_problem(
                target_os, check_name, ordered_ids, na_ids, smoke_baseline=is_smoke, expected_table=expected_table
            )
    else:
        ids_err = None
    if ids_err:
        entry["outcome"] = "failed"
        entry["reason"] = ids_err
        entry["failed_cases"].append({"id": f"{check_name}-expected-cases", "requirement": None, "reason": ids_err})
        return entry, None

    # Check-specific evidence and raw-sample statistics integrity checks.
    if check_name == "document" and entry["outcome"] != "failed":
        for case in cases:
            if not document_checks.consistent(case, target_os):
                entry["outcome"] = "failed"
                entry["reason"] = f"missing or contradictory document evidence in {case['id']}"
                entry["failed_cases"].append({"id": "document-evidence-contradiction",
                                              "requirement": case.get("requirement"), "reason": entry["reason"]})
                return entry, None

    if check_name == "shell" and entry["outcome"] != "failed":
        for case in cases:
            if not shell_checks.consistent(case, target_os):
                entry["outcome"] = "failed"
                entry["reason"] = f"missing or contradictory shell evidence in {case['id']}"
                entry["failed_cases"].append({"id": "shell-evidence-contradiction",
                                              "requirement": case.get("requirement"), "reason": entry["reason"]})
                return entry, None

    if check_name in ("sandbox", "ipc") and entry["outcome"] != "failed":
        for case in cases:
            if case.get("outcome") != "passed":
                continue
            if "expected" not in case or "observed" not in case or case["expected"] is None or case["observed"] is None:
                msg = f"missing expected/observed in passed case {case['id']}"
                entry["outcome"] = "failed"
                entry["reason"] = msg
                entry["failed_cases"].append({"id": f"{check_name}-evidence-contradiction", "requirement": case.get("requirement"), "reason": msg})
                return entry, None
            exp_val, obs_val = case["expected"], case["observed"]
            if exp_val != obs_val:
                msg = f"contradictory access decision in {case['id']}: expected {exp_val!r}, observed {obs_val!r}"
                entry["outcome"] = "failed"
                entry["reason"] = msg
                entry["failed_cases"].append({"id": f"{check_name}-evidence-contradiction", "requirement": case.get("requirement"), "reason": msg})
                return entry, None

    if check_name == "frame" and entry["outcome"] == "passed":
        table = expected_table if expected_table is not None else load_expected_cases()
        required_pixel_ids = table[target_os]["frame"]["pixel_data_required"]
        cases_by_id = {c["id"]: c for c in cases}
        bad_pixel_cases = []
        for cid in required_pixel_ids:
            case = cases_by_id.get(cid)
            obs = case.get("observed") if isinstance(case, dict) else None
            if (
                not isinstance(obs, dict)
                or type(obs.get("compared_pixels")) is not int
                or obs["compared_pixels"] <= 0
                or type(obs.get("mismatched_pixels")) is not int
                or obs["mismatched_pixels"] != 0
                or type(obs.get("max_diff")) is not int
                or obs["max_diff"] < 0
                or type(obs.get("tolerance")) is not int
                or obs["tolerance"] < 0
                or obs["max_diff"] > obs["tolerance"]
                or obs.get("sha_matches") is not True
            ):
                bad_pixel_cases.append(cid)
        if bad_pixel_cases:
            msg = "frame pixel data missing or invalid: " + ", ".join(bad_pixel_cases[:5])
            entry["outcome"] = "failed"
            entry["reason"] = msg
            entry["failed_cases"].append({"id": "frame-evidence-contradiction", "requirement": "E00-REQ-30", "reason": msg})
            return entry, None
        frame_ev = ev.extract_frame_evidence(data)
        if frame_ev["compared_case_count"] == 0:
            msg = "frame report has no pixel comparison data"
            entry["outcome"] = "failed"
            entry["reason"] = msg
            entry["failed_cases"].append({"id": "frame-evidence-contradiction", "requirement": "E00-REQ-30", "reason": msg})
            return entry, None
        if not frame_ev["all_pixel_cases_matched"]:
            msg = "frame report claims passed with mismatched pixels or hash"
            entry["outcome"] = "failed"
            entry["reason"] = msg
            entry["failed_cases"].append({"id": "frame-evidence-contradiction", "requirement": "E00-REQ-30", "reason": msg})
            return entry, None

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
        struct_probs = rb.validate_baseline_structure(data, target_os)
        if struct_probs:
            entry["stats_verified"] = False
            entry["stats_problems"] = struct_probs
            entry["outcome"] = "failed"
            entry["reason"] = "baseline structure invalid: " + "; ".join(struct_probs[:3])
            entry["failed_cases"].append({
                "id": "baseline-stats-integrity",
                "requirement": "E00-REQ-22, E00-REQ-23",
                "reason": "; ".join(struct_probs[:3]),
            })
            return entry, None

        stat_probs = bs.verify_report_stats(data) + rb.check_baseline_internal_consistency(
            data, target_os, expected_revision
        )
        if entry["outcome"] == "passed" or data.get("baseline_status") == "complete":
            stat_probs += rb.check_baseline_groups_complete(data, target_os, require_full=True)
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
        smoke_group_probs = rb.check_baseline_groups_complete(data, target_os, require_full=False)
        is_clean_smoke = (
            entry["outcome"] == "untested"
            and req.get("smoke_mode") is True
            and untested_ids == [SMOKE_CASE_ID]
            and not req.get("overrides")
            and req.get("both_modes") is True
            and not smoke_group_probs
        )
        entry["smoke_only"] = is_clean_smoke
        if is_clean_smoke:
            entry["reason"] = "smoke run, not a baseline"
        elif (
            entry["outcome"] == "untested"
            and req.get("smoke_mode") is True
            and untested_ids == [SMOKE_CASE_ID]
            and smoke_group_probs
        ):
            entry["reason"] = "incomplete smoke baseline: " + "; ".join(smoke_group_probs[:3])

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
    outcomes = [checks[name].get("outcome") for name in MANDATORY_CHECKS]
    if any(not isinstance(o, str) or o not in ("passed", "untested") for o in outcomes):
        return "failed"
    if any(o == "untested" for o in outcomes):
        return "untested"
    return "passed"


def compute_combined_outcome(outcomes):
    """failed if any platform failed; else untested if any untested; else passed."""
    if any(not isinstance(o, str) or o not in ("passed", "untested") for o in outcomes):
        return "failed"
    if any(o == "untested" for o in outcomes):
        return "untested"
    return "passed"


def platform_reason(checks, platform_outcome):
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
