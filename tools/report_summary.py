"""Markdown summary rendering and safe text escaping for CI reports (E00-S9).

Pure module moved out of tools/report_evidence.py. Standard library only;
no network calls, no subprocesses.
"""

import math

REFERENCE_DEVICE_NOTE = (
    "CI runners are not the OQ-1 reference device (owner decision pending); "
    "these numbers are synthetic baseline observations, not product release thresholds."
)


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
        s.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("`", "'")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("@", "\\@")
        .replace("![", "\\![")
        .replace("[", "\\[")
        .replace("]", "\\]")
    )
    if s.startswith("#"):
        s = "\\" + s
    if len(s) > max_len:
        s = s[:max_len].rstrip("\\")
        amp = s.rfind("&")
        if amp != -1 and ";" not in s[amp:]:
            s = s[:amp]
    return s


def _is_finite_num(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _fmt_mib(num_bytes):
    if not _is_finite_num(num_bytes):
        return "n/a"
    return f"{num_bytes / (1024 * 1024):.1f} MiB"


def _fmt_desktop_mem(dm):
    if not isinstance(dm, dict):
        return "n/a"
    mem = dm.get("median_combined_memory_bytes")
    if not _is_finite_num(mem):
        return "n/a"
    base = _fmt_mib(mem)
    settle = dm.get("settle_s")
    if _is_finite_num(settle):
        s_str = str(int(settle)) if float(settle).is_integer() else f"{settle:g}"
        return f"{base} at {s_str} s"
    return base


def _fmt_ms(val):
    if not _is_finite_num(val):
        return "n/a"
    return f"{val:.1f} ms"


def _fmt_check_cell(check):
    if not isinstance(check, dict):
        return "absent"
    outcome = str(check.get("outcome", "unknown"))
    counts = check.get("case_counts") if isinstance(check.get("case_counts"), dict) else {}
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
        detail = f"{detail} — {reason}"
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
        "| OS | Native S2 pixels | PNG S2 | Sandbox | IPC | Document | Shell | Startup p95 | Desktop memory | PNG CLI p95 | PNG peak RSS | Baseline |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|",
    ])
    def _as_dict(obj):
        return obj if isinstance(obj, dict) else {}

    for os_name in ("linux", "macos"):
        p = _as_dict(platforms.get(os_name))
        ev = _as_dict(p.get("evidence"))
        px = _as_dict(_as_dict(ev.get("pixel_comparisons")).get("native_window"))
        png_ev = _as_dict(_as_dict(ev.get("pixel_comparisons")).get("png"))
        sb = _as_dict(_as_dict(_as_dict(ev.get("access_decisions")).get("sandbox")).get("summary"))
        ipc = _as_dict(_as_dict(_as_dict(ev.get("access_decisions")).get("ipc")).get("summary"))
        doc = _as_dict(_as_dict(ev.get("access_decisions")).get("document"))
        counts = _as_dict(doc.get("summary"))
        doc_str = sanitize_markdown_text(f"{counts.get('passed')}/{counts.get('total')}") if doc.get("available") else "n/a"
        shell_ev = _as_dict(ev.get("shell"))
        shell_counts = _as_dict(shell_ev.get("summary"))
        shell_str = (
            sanitize_markdown_text(f"{shell_counts.get('passed')}/{shell_counts.get('total')}")
            if shell_ev.get("available") else "n/a"
        )
        base = _as_dict(ev.get("baseline"))
        m = _as_dict(base.get("metrics"))
        st = _as_dict(m.get("startup_to_input"))
        dm = _as_dict(m.get("desktop_memory"))
        pd = _as_dict(m.get("png_cli_duration"))
        pm = _as_dict(m.get("png_cli_peak_memory"))

        px_str = (
            f"{px['total_compared_pixels']} px ({px['total_mismatched_pixels']} bad)"
            if px.get("available") and px.get("total_compared_pixels") is not None
            else "n/a"
        )
        png_str = sanitize_markdown_text(png_ev.get("outcome") or "n/a")
        sb_str = (
            sanitize_markdown_text(f"{sb.get('passed')}/{sb.get('total')} ({sb.get('denied_observed')} denied)")
            if sb
            else "n/a"
        )
        ipc_str = sanitize_markdown_text(f"{ipc.get('passed')}/{ipc.get('total')}") if ipc else "n/a"
        b_status = base.get("baseline_status") or "n/a"
        if st.get("valid_runs") is not None:
            b_status = f"{b_status} ({st['valid_runs']}/{st['attempted_runs']} valid, {st['excluded_runs']} excl)"
        lines.append(
            f"| {os_name} | {sanitize_markdown_text(px_str)} | {png_str} | {sb_str} | {ipc_str} | {doc_str} | {shell_str} | "
            f"{_fmt_ms(st.get('p95_startup_to_input_ms'))} | "
            f"{_fmt_desktop_mem(dm)} | "
            f"{_fmt_ms(pd.get('p95_duration_ms'))} | "
            f"{_fmt_mib(pm.get('p95_peak_rss_bytes'))} | {sanitize_markdown_text(b_status)} |"
        )

    lines.extend(["", f"> {REFERENCE_DEVICE_NOTE}", ""])
    return "\n".join(lines)
