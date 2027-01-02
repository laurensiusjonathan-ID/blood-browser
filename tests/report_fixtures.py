"""Shared offline synthetic report fixtures for S9 tests."""

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import baseline_stats as bs  # noqa: E402
import common  # noqa: E402
import document_checks  # noqa: E402
import frame_checks as fc  # noqa: E402
import platform_report as pr  # noqa: E402
import png_probe  # noqa: E402
import shell_checks  # noqa: E402
from shell_checks import DARK_ACCENT, DARK_SURFACE, LIGHT_ACCENT, LIGHT_SURFACE  # noqa: E402

REV_A = "a" * 40
REV_B = "b" * 40
PR_SHA = "c" * 40
W, H = 448, 284
EXPECTED_SHA = fc.fnv1a64(fc.expected_pattern_bytes(W, H))


def fill_expected_cases(cases, os_name, check_name, *, smoke_baseline=False):
    """Add any remaining expected case IDs from tools/expected_cases.json as passed."""
    table = pr.load_expected_cases()
    want_ids = list(table[os_name][check_name]["ids"])
    if check_name == "baseline" and smoke_baseline:
        want_ids.append(pr.SMOKE_CASE_ID)
    seen = {c["id"] for c in cases}
    for cid in want_ids:
        if cid in seen:
            continue
        seen.add(cid)
        cases.append({"id": cid, "requirement": "E00-TEST", "expected": "ok", "observed": "ok", "outcome": "passed"})
    return cases


def platform_for(os_name):
    if os_name == "linux":
        return {"os": "linux", "arch": "x86_64", "os_version": "6.8.0-test"}
    return {"os": "darwin", "arch": "arm64", "os_version": "15.8.3"}


def _baseline_sample(kind, os_name, attempt):
    ext = {"verified": True, "child_of_desktop": True, "reasons": []}
    s = {
        "attempt": attempt,
        "exit_code": 0,
        "sandbox": "verified",
        "sandbox_error": None,
        "sandbox_os": bs.EXPECTED_OS_CODE[os_name],
        "sandbox_layers": bs.EXPECTED_LAYERS[os_name],
        "sandbox_abi": 4 if os_name == "linux" else 0,
        "renderer_pid": 3000 + attempt,
        "width": W,
        "height": H,
        "frame_sha": EXPECTED_SHA,
        "external_sandbox": ext,
        "pixels_matched": True,
        "mismatched_pixels": 0,
        "no_leftover_processes": True,
        "valid": True,
        "invalid_reasons": [],
    }
    if kind == "desktop_startup":
        s.update(
            field_focused=True,
            first_char_accepted=True,
            no_log_leaks=True,
            startup_to_input_ms=140.0 + attempt * 0.5,
            harness_ready_ms=120.0,
            app_ready_ms=115.0,
            app_first_char_ms=130.0,
            harness_input_tool_ms=15.0,
        )
    elif kind == "desktop_memory":
        s.update(
            no_log_leaks=True,
            combined_memory_bytes=120_000_000 + attempt * 4096,
            combined_rss_bytes=140_000_000 + attempt * 4096,
            process_count=2,
            all_processes_measured=True,
            renderer_in_memory_sum=True,
            idle_cpu_s=0.05,
            idle_cpu_pct=0.167,
            idle_interval_s=30.0,
        )
    elif kind == "png_duration":
        s.update(output_written=True, decoded_png_sha=EXPECTED_SHA, duration_ms=6.0 + attempt * 0.05)
    elif kind == "png_memory":
        s.update(output_written=True, decoded_png_sha=EXPECTED_SHA, peak_rss_bytes=4_500_000 + attempt * 1024)
    ok, reasons = bs.validate_sample(s, kind, os_name, EXPECTED_SHA, (W, H))
    s["valid"] = ok
    s["invalid_reasons"] = reasons
    return s


def make_baseline_report(os_name="linux", revision=REV_A, *, smoke=False, git_dirty=False):
    runs = 3 if smoke else 30
    settle = 2.0 if smoke else 30.0
    ds = [_baseline_sample("desktop_startup", os_name, i) for i in range(runs)]
    dm = [_baseline_sample("desktop_memory", os_name, i) for i in range(runs)]
    pd = [_baseline_sample("png_duration", os_name, i) for i in range(runs)]
    pm = [_baseline_sample("png_memory", os_name, i) for i in range(runs)]

    ds_st = bs.summarize_series(ds, "desktop_startup", os_name, EXPECTED_SHA, (W, H))
    dm_st = bs.summarize_series(dm, "desktop_memory", os_name, EXPECTED_SHA, (W, H), settle_s=settle)
    pd_st = bs.summarize_series(pd, "png_duration", os_name, EXPECTED_SHA, (W, H))
    pm_st = bs.summarize_series(pm, "png_memory", os_name, EXPECTED_SHA, (W, H))

    prov = {
        "os": os_name,
        "os_version": "Ubuntu 24.04.3 LTS" if os_name == "linux" else "macOS 15.8.3",
        "arch": "x86_64" if os_name == "linux" else "arm64",
        "cpu": "Synthetic CPU (4 logical CPUs)",
        "memory_bytes": 8 * 1024**3,
        "revision": revision,
        "git_dirty": git_dirty,
        "pin_valid": True,
        "pin_version": "0.0.30",
        "baseline_eligible": not git_dirty,
        "device_class": "ci_runner_not_reference_device",
        "device_note": "CI/local machine is not the OQ-1 reference device (owner decision pending)",
        "frame_kind": "synthetic frame, not product thresholds",
        "thresholds": "none",
    }
    d_status = "complete" if (ds_st["complete"] and dm_st["complete"]) else "incomplete"
    p_status = "complete" if (pd_st["complete"] and pm_st["complete"]) else "incomplete"
    groups = {
        f"{os_name}_desktop": {
            "config": {"os": os_name, "mode": "desktop", "revision": revision, "settle_s": settle},
            "raw_samples": {"startup": ds, "memory": dm},
            "statistics": {"startup": ds_st, "memory": dm_st},
            "status": d_status,
        },
        f"{os_name}_png": {
            "config": {"os": os_name, "mode": "png", "revision": revision},
            "raw_samples": {"duration": pd, "memory": pm},
            "statistics": {"duration": pd_st, "memory": pm_st},
            "status": p_status,
            "memory_method": "gnu_time_%M" if os_name == "linux" else "wait4_ru_maxrss",
            "floor_peak_rss_bytes": 1_290_240,
        },
    }
    cases = [
        {"id": "build-release", "requirement": "E00-REQ-22", "expected": "built", "observed": {}, "outcome": "passed"},
        {"id": "frame-origin-desktop", "requirement": "E00-REQ-22", "expected": "ok", "observed": {}, "outcome": "passed"},
        {"id": "frame-origin-png", "requirement": "E00-REQ-22", "expected": "ok", "observed": {}, "outcome": "passed"},
        {
            "id": "baseline-provenance",
            "requirement": "E00-REQ-22",
            "expected": "clean",
            "observed": prov,
            "outcome": "passed" if not git_dirty else ("untested" if smoke else "failed"),
        },
        {"id": "desktop-startup", "requirement": "E00-REQ-24", "expected": "ok", "observed": ds_st, "outcome": "passed"},
        {"id": "desktop-memory", "requirement": "E00-REQ-25", "expected": "ok", "observed": dm_st, "outcome": "passed"},
        {"id": "png-duration", "requirement": "E00-REQ-26", "expected": "ok", "observed": pd_st, "outcome": "passed"},
        {"id": "png-memory", "requirement": "E00-REQ-26", "expected": "ok", "observed": pm_st, "outcome": "passed"},
        {"id": "frame-hash-match", "requirement": "E00-REQ-22", "expected": "match", "observed": {}, "outcome": "passed"},
        {"id": "stats-integrity", "requirement": "E00-REQ-22", "expected": "verified", "observed": "verified", "outcome": "passed"},
    ]
    if smoke:
        cases.append({
            "id": "baseline-sample-requirement",
            "requirement": "E00-REQ-24, E00-REQ-25, E00-REQ-26",
            "expected": "at least 30 valid runs",
            "observed": {"status": "incomplete", "reason": "smoke mode (3 runs, 2.0s settle); fewer than 30 valid runs is incomplete"},
            "outcome": "untested",
        })
    outcome = common.overall(cases)
    baseline_status = "complete" if (outcome == "passed" and not smoke and not git_dirty) else ("failed" if outcome == "failed" else "incomplete")
    return {
        "schema": 1,
        "check": "baseline",
        "outcome": outcome,
        "baseline_status": baseline_status,
        "revision": revision,
        "platform": platform_for(os_name),
        "provenance": prov,
        "frame": {"width": W, "height": H, "expected_sha": EXPECTED_SHA},
        "requested": {
            "runs": runs,
            "settle_s": settle,
            "modes": ["desktop", "png"],
            "smoke_mode": smoke,
            "overrides": [],
            "both_modes": True,
        },
        "replacements": {"used": 0, "max": 3},
        "methods": {"p95": bs.P95_METHOD, "median": bs.MEDIAN_METHOD, "outliers": bs.OUTLIER_POLICY},
        "groups": groups,
        "cases": cases,
    }


def make_png_report(os_name="linux", revision=REV_A):
    dur_runs = [{"run": i, "duration_s": round(0.0007 + i * 0.00001, 6), "decoded": True, "matched": True} for i in range(30)]
    mem_runs = [{"run": i, "peak_rss_bytes": 2_200_000 + i * 4096, "decoded": True, "matched": True} for i in range(30)]
    alpha_runs = [{"run": 0, "duration_s": 0.0008, "decoded": True, "matched": True}]
    method = "gnu_time_%M" if os_name == "linux" else "wait4_ru_maxrss"
    floor = 1_290_240
    st = {**png_probe.summarize(dur_runs), **png_probe.memory_summary(mem_runs, floor, method)}
    configs = {}
    for cname in ("no_display", "no_gpu_driver"):
        configs[cname] = {
            "duration_runs": copy.deepcopy(dur_runs),
            "alpha_runs": copy.deepcopy(alpha_runs),
            "memory_runs": copy.deepcopy(mem_runs),
            "stats": dict(st),
        }
    cases = [
        {"id": "build-release", "requirement": "E00-REQ-10", "expected": "built", "observed": "out/bin/headless-release", "outcome": "passed"},
        {"id": "probe-png-file-no_display", "requirement": "E00-REQ-10", "expected": "ok", "observed": "file written and matches", "outcome": "passed"},
        {"id": "probe-png-file-no_gpu_driver", "requirement": "E00-REQ-10", "expected": "ok", "observed": "file written and matches", "outcome": "passed"},
        {"id": "decode-compare-classification", "requirement": "E00-REQ-12", "expected": "decoded", "observed": "122 images decoded and compared", "outcome": "passed"},
        {"id": "perf-no_display", "requirement": "E00-REQ-13", "expected": "30 runs", "observed": dict(st), "outcome": "passed"},
        {"id": "perf-no_gpu_driver", "requirement": "E00-REQ-13", "expected": "30 runs", "observed": dict(st), "outcome": "passed"},
    ]
    if os_name == "macos":
        cases.append({
            "id": "no-dri-open",
            "requirement": "E00-REQ-10",
            "expected": "no /dev/dri",
            "observed": "macOS has no /dev/dri",
            "outcome": "not_applicable",
        })
    fill_expected_cases(cases, os_name, "png")
    return {
        "schema": 1,
        "check": "png",
        "outcome": common.overall(cases),
        "revision": revision,
        "platform": platform_for(os_name),
        "cases": cases,
        "configurations": configs,
    }


def make_shell_report(os_name, revision):
    """A passed shell.json whose per-case numbers satisfy shell_checks.consistent."""
    focus_ring = {
        "ok": True, "top_border_rgb": [LIGHT_ACCENT[0], LIGHT_ACCENT[1], LIGHT_ACCENT[2]],
        "bottom_border_rgb": [LIGHT_ACCENT[0], LIGHT_ACCENT[1], LIGHT_ACCENT[2]],
        "top_gap_rgb": [LIGHT_SURFACE[0], LIGHT_SURFACE[1], LIGHT_SURFACE[2]],
        "bottom_gap_rgb": [LIGHT_SURFACE[0], LIGHT_SURFACE[1], LIGHT_SURFACE[2]],
        "expected_accent": list(LIGHT_ACCENT), "expected_surface": list(LIGHT_SURFACE),
    }
    dark_ring = {
        "ok": True, "top_border_rgb": list(DARK_ACCENT), "bottom_border_rgb": list(DARK_ACCENT),
        "top_gap_rgb": list(DARK_SURFACE), "bottom_gap_rgb": list(DARK_SURFACE),
        "expected_accent": list(DARK_ACCENT), "expected_surface": list(DARK_SURFACE),
    }
    toolbar = {"ok": True, "changed_outside_field": 0, "sample_outside_changes": [],
               "changed_inside_field": 0, "field_changed_band_px": 0, "caret_limit_px": 3,
               "forbidden_color_hits": 0}
    is_mac = os_name == "macos"

    def dec(px, mx):
        return (px, mx) if is_mac else (None, None)

    empty_px, empty_mx = dec(450, 3)
    page_px, page_mx = dec(1110, 26)
    exact_px, exact_mx = dec(857, 26)
    over_px, over_mx = dec(922, 26)
    kept_px, kept_mx = dec(283, 23)
    right_px, right_mx = dec(201, 2)
    bot_px, bot_mx = dec(257, 2)
    cur_px, cur_mx = dec(1035, 26)
    fin_px, fin_mx = dec(965, 26)
    dark_px, dark_mx = dec(1110, 46)

    cases = [
        {"id": "shell_first_char_without_click", "requirement": "E01-REQ-23",
         "expected": "empty light shell focused, first typed character without clicking",
         "observed": {"layout_ok": True, "empty_surface_matches": True,
                      "empty_mismatches": 0, "empty_decoration_pixels": empty_px,
                      "empty_decoration_max_diff": empty_mx, "focus_ring": focus_ring,
                      "first_char_len": 1, "field_changed_band_px": 8, "ink_columns": 12,
                      "caret_limit_px": 3},
         "outcome": "passed"},
        {"id": "shell_enter_and_escape", "requirement": "E01-REQ-23",
         "expected": "Enter does nothing and Escape restores the address",
         "observed": {"enter_noop": True, "revert_empty_len": 0, "committed_len": 12,
                      "edited_len": 13, "reverted_len": 12, "reverted_pixels_match": True},
         "outcome": "passed"},
        {"id": "shell_toolbar_clipped_magenta", "requirement": "E01-REQ-25",
         "expected": "oversized magenta page paints only the page area",
         "observed": {"frame_sent_px": [600, 500], "page_rect": [0, 60, 480, 284],
                      "page_matches_magenta": True, "page_mismatches": 0,
                      "page_decoration_pixels": page_px, "page_decoration_max_diff": page_mx,
                      "toolbar": dict(toolbar)},
         "outcome": "passed"},
        {"id": "shell_page_pixels_match_frame", "requirement": "E01-REQ-22, E01-REQ-25",
         "expected": "page pixels equal the sent frame and oversized frames clip",
         "observed": {"exact_matches": True, "exact_mismatches": 0,
                      "exact_decoration_pixels": exact_px, "exact_decoration_max_diff": exact_mx,
                      "sha_matches": True,
                      "oversized_clipped_matches": True, "oversized_mismatches": 0,
                      "oversized_decoration_pixels": over_px, "oversized_decoration_max_diff": over_mx,
                      "toolbar_untouched": True},
         "outcome": "passed"},
        {"id": "shell_grow_shows_background", "requirement": "E01-REQ-24",
         "expected": "growth keeps the old frame and fills new space with background",
         "observed": {"old_gen": 3, "new_gen": 5, "old_frame_kept_1to1": True,
                      "kept_mismatches": 0, "kept_decoration_pixels": kept_px,
                      "kept_decoration_max_diff": kept_mx,
                      "right_strip_background": True, "right_mismatches": 0,
                      "right_decoration_pixels": right_px, "right_decoration_max_diff": right_mx,
                      "bottom_strip_background": True, "bottom_mismatches": 0,
                      "bottom_decoration_pixels": bot_px, "bottom_decoration_max_diff": bot_mx},
         "outcome": "passed"},
        {"id": "shell_late_old_frame_ignored", "requirement": "E01-REQ-24",
         "expected": "a late old-generation frame is ignored",
         "observed": {"stale_gen": 3, "current_gen": 5, "ignored_before_new_frame": "ignored",
                      "ignored_after_new_frame": "ignored", "shown_generation": 5,
                      "current_matches": True, "current_mismatches": 0,
                      "current_decoration_pixels": cur_px, "current_decoration_max_diff": cur_mx,
                      "changed_pixels": 0, "frames_watched": 40, "changed_frames": 0},
         "outcome": "passed"},
        {"id": "shell_repeated_resize_newest_generation", "requirement": "E01-REQ-24",
         "expected": "repeated resizing settles on the newest generation",
         "observed": {"start_gen": 5, "burst_gen": 9, "final_gen": 10,
                      "intermediate_ignored": "ignored", "final_matches": True,
                      "final_mismatches": 0, "final_decoration_pixels": fin_px,
                      "final_decoration_max_diff": fin_mx,
                      "final_page_rect": [0, 76, 600, 374]},
         "outcome": "passed"},
        {"id": "shell_loading_state", "requirement": "E01-REQ-22",
         "expected": "loading indicator renders inside the page area",
         "observed": {"status": "shown",
                      "ink": {"ink_pixels": 180, "ink_height_px": 24, "ink_width_px": 24,
                              "digest": "0f1e2d3c4b5a6978"},
                      "toolbar_untouched": True},
         "outcome": "passed"},
        {"id": "shell_messages_and_typing", "requirement": "E01-REQ-26, E01-REQ-27",
         "expected": "all fixed messages render distinctly, wrap, and typing still works",
         "observed": {"all_codes_shown": True, "distinct_message_renders": True,
                      "wrapped_ink_height_px": 44, "wrapped_multiline": True,
                      "typing_after_message_ok": True, "typed_field_band_px": 9,
                      "codes": {code: {"ok": True, "ink_pixels": 150 + i, "ink_height_px": 20 + i}
                                for i, code in enumerate(shell_checks.MESSAGE_CODES)}},
         "outcome": "passed"},
        {"id": "shell_clean_exit_no_process_left", "requirement": "E01-REQ-27",
         "expected": "close exits 0 with one close event and no leftover processes",
         "observed": {"exit_rc": 0, "close_reasons": ["closed"], "processes_left": []},
         "outcome": "passed"},
        {"id": "shell_dark_theme_and_native_close", "requirement": "E01-REQ-22",
         "expected": "dark theme renders and native close exits cleanly",
         "observed": {"theme": "dark", "dark_surface_matches": True,
                      "dark_surface_mismatches": 0, "dark_surface_decoration_pixels": dark_px,
                      "dark_surface_decoration_max_diff": dark_mx, "dark_focus_ring": dark_ring,
                      "exit_rc": 0, "close_reasons": ["closed"], "processes_left": []},
         "outcome": "passed"},
        {"id": "shell_cli_validation", "requirement": "E01-REQ-22",
         "expected": "invalid arguments exit 2 with usage on stderr",
         "observed": {argv: {"exit_rc": 2, "usage": True}
                      for argv in ("--theme sepia", "--width 0", "--height", "--bogus 1")},
         "outcome": "passed"},
    ]
    return {
        "schema": 1, "check": "shell", "platform": platform_for(os_name),
        "revision": revision, "outcome": "passed",
        "cases": fill_expected_cases(cases, os_name, "shell"),
    }


def make_all_reports(os_name="linux", revision=REV_A, *, smoke_baseline=False, macos_window_limit=False):
    plat = platform_for(os_name)
    h1, h2 = "1" * 64, "2" * 64
    toolchain = {
        "schema": 1,
        "check": "toolchain",
        "outcome": "passed",
        "revision": revision,
        "platform": plat,
        "compiler": {"version": "0.0.30", "archive_sha256": h1, "blood_sha256": h2},
        "runs": [
            {"build_ms": 1000, "binary_sha256": h1, "output_sha256": h2},
            {"build_ms": 500, "binary_sha256": h1, "output_sha256": h2},
        ],
        "output": pr.EXPECTED_TOOLCHAIN_OUTPUT,
        "identical": True,
    }
    depgraph = {
        "schema": 1,
        "check": "depgraph",
        "outcome": "passed",
        "revision": revision,
        "platform": plat,
        "cases": fill_expected_cases(
            [{"id": "graph-engine", "requirement": "E00-REQ-04", "expected": "clean", "observed": [], "outcome": "passed"}],
            os_name,
            "depgraph",
        ),
    }
    pattern = {
        "schema": 1,
        "check": "pattern",
        "outcome": "passed",
        "revision": revision,
        "platform": plat,
        "cases": [
            {"id": "dump-pattern-headless", "requirement": "E00-REQ-03", "expected": "2x2", "observed": "2x2", "exit_status": 0, "outcome": "passed"},
            {"id": "dump-pattern-desktop", "requirement": "E00-REQ-03", "expected": "2x2", "observed": "2x2", "exit_status": 0, "outcome": "passed"},
        ],
    }
    ipc_cases = [
        {"id": "read_granted", "requirement": "E00-REQ-14", "expected": "allowed", "observed": "allowed", "outcome": "passed", "privileged_effects": 0},
        {"id": "read_ungranted", "requirement": "E00-REQ-15", "expected": "denied", "observed": "denied", "outcome": "passed", "privileged_effects": 0},
    ]
    if os_name == "macos":
        ipc_cases.append({
            "id": "sigkill_controller_hung",
            "requirement": "E00-REQ-16",
            "expected": "child gone",
            "observed": "not run: macOS has no parent-death signal",
            "outcome": "not_applicable",
            "privileged_effects": 0,
        })
    fill_expected_cases(ipc_cases, os_name, "ipc")
    ipc = {
        "schema": 1,
        "check": "ipc",
        "outcome": common.overall(ipc_cases),
        "revision": revision,
        "platform": plat,
        "sandbox": "required (S7): synthetic data only",
        "cases": ipc_cases,
    }
    sandbox_cases = [
        {"id": "read", "requirement": "E00-REQ-19", "expected": "allowed", "observed": "allowed", "mechanism": "Landlock" if os_name == "linux" else "Seatbelt", "errno": 0, "outcome": "passed"},
        {"id": "socket_inet", "requirement": "E00-REQ-19", "expected": "denied", "observed": "denied", "mechanism": "seccomp" if os_name == "linux" else "Seatbelt", "errno": 1, "outcome": "passed"},
        {"id": "passwd", "requirement": "E00-REQ-19", "expected": "denied", "observed": "denied", "mechanism": "Landlock" if os_name == "linux" else "Seatbelt", "errno": 13, "outcome": "passed"},
    ]
    if os_name == "macos":
        sandbox_cases.append({
            "id": "injection",
            "requirement": "E00-REQ-20",
            "expected": "Linux",
            "observed": "Linux strace only",
            "mechanism": "strace",
            "errno": None,
            "outcome": "not_applicable",
        })
    fill_expected_cases(sandbox_cases, os_name, "sandbox")
    sandbox = {
        "schema": 1,
        "check": "sandbox",
        "outcome": common.overall(sandbox_cases),
        "revision": revision,
        "platform": plat,
        "active_layers": 31 if os_name == "linux" else 41,
        "landlock_abi": 4 if os_name == "linux" else None,
        "policy": {"core": 0, "nofile": 16},
        "verification": "verified",
        "cases": sandbox_cases,
    }
    window_cases = [
        {
            "id": "window_open",
            "requirement": "E00-REQ-05, E00-REQ-06",
            "expected": "ok",
            "observed": {
                "field_changed_pixels": 210,
                "field_changed_column_band_px": 12,
                "typed_ink_columns": 12,
                "resized_ink_columns": 12,
                "redrawn": True,
                "negative_control": {"caret_only": True},
            },
            "outcome": "passed",
        },
        {
            "id": "window_reopen",
            "requirement": "E00-REQ-05, E00-REQ-06",
            "expected": "ok",
            "observed": {
                "field_changed_pixels": 225,
                "field_changed_column_band_px": 14,
                "typed_ink_columns": 14,
                "resized_ink_columns": 14,
                "redrawn": True,
                "negative_control": {"caret_only": True},
            },
            "outcome": "passed",
        },
        {
            "id": "typed_characters_differ",
            "requirement": "E00-REQ-05",
            "expected": "differ",
            "observed": {
                "different": True,
                "open_width": 6,
                "open_height": 7,
                "reopen_width": 12,
                "reopen_height": 9,
            },
            "outcome": "passed",
        },
    ]
    if os_name == "macos" and macos_window_limit:
        window_cases.append({
            "id": "req06_no_window_server",
            "requirement": "E00-REQ-06",
            "expected": "exit 2",
            "observed": {"untested_reason": "macOS 15 runner always has a window-server session"},
            "outcome": "untested",
        })
    fill_expected_cases(window_cases, os_name, "window")
    window = {
        "schema": 1,
        "check": "window",
        "outcome": common.overall(window_cases),
        "revision": revision,
        "platform": plat,
        "cases": window_cases,
    }
    frame_prefix = "frame_scale1" if os_name == "linux" else "frame_display"
    frame_table = pr.load_expected_cases()[os_name]["frame"]
    frame_cases = [
        {
            "id": f"{frame_prefix}_open_pattern",
            "requirement": "E00-REQ-07, E00-REQ-09",
            "expected": "matches S2",
            "observed": {
                "expected_rect": [16, 64, 448, 284],
                "compared_pixels": 127232,
                "mismatched_pixels": 0,
                "max_diff": 0,
                "tolerance": 0 if os_name == "linux" else 2,
                "sha_matches": True,
                "profile": "none" if os_name == "linux" else "display",
                "screen": f"out/screens/{frame_prefix}_open_pattern.png",
            },
            "outcome": "passed",
        },
        {
            "id": f"{frame_prefix}_alpha_black",
            "requirement": "E00-REQ-09",
            "expected": "matches composite.json",
            "observed": {
                "expected_rect": [16, 64, 448, 284],
                "compared_pixels": 117384,
                "mismatched_pixels": 0,
                "max_diff": 0,
                "tolerance": 0 if os_name == "linux" else 2,
                "sha_matches": True,
                "profile": "none" if os_name == "linux" else "display",
                "screen": f"out/screens/{frame_prefix}_alpha_black.png",
            },
            "outcome": "passed",
        },
    ]
    seen_frame = {c["id"] for c in frame_cases}
    for cid in frame_table["pixel_data_required"]:
        if cid in seen_frame:
            continue
        seen_frame.add(cid)
        frame_cases.append({
            "id": cid,
            "requirement": "E00-REQ-07",
            "expected": "matches reference",
            "observed": {
                "expected_rect": [16, 64, 40, 25],
                "compared_pixels": 1000,
                "mismatched_pixels": 0,
                "max_diff": 0,
                "tolerance": 0 if os_name == "linux" else 2,
                "sha_matches": True,
                "profile": "none" if os_name == "linux" else "display",
                "screen": f"out/screens/{cid}.png",
            },
            "outcome": "passed",
        })
    frame = {
        "schema": 1,
        "check": "frame",
        "outcome": "passed",
        "revision": revision,
        "platform": plat,
        "cases": frame_cases,
    }
    fill_expected_cases(frame["cases"], os_name, "frame")
    verify_rep = {
        "schema": 1,
        "check": "verify",
        "outcome": "passed",
        "revision": revision,
        "platform": plat,
        "cases": fill_expected_cases([], os_name, "verify"),
    }
    document_details = {
        **{key: dict(child_gone=True) for key in document_checks.REPLY_CODES},
        "symlink_swap": dict(accepted=32, denied=32, swaps=300),
        "marker_trace": dict(attempts=14),
        "outbound": dict(errno=1, control_connected=True),
    }
    ci_steps_rep = {
        "schema": 1,
        "check": "ci_steps",
        "outcome": "passed",
        "revision": revision,
        "platform": plat,
        "cases": fill_expected_cases([], os_name, "ci_steps"),
    }
    return {
        "toolchain": toolchain,
        "verify": verify_rep,
        "depgraph": depgraph,
        "pattern": pattern,
        "png": make_png_report(os_name, revision),
        "ipc": ipc,
        "sandbox": sandbox,
        "document": {
            "schema": 1, "check": "document", "platform": plat, "revision": revision, "outcome": "passed",
            "cases": [
                dict(id=key, requirement="E01-TEST", expected=value, observed="Linux strace only", outcome="not_applicable")
                if os_name == "macos" and key in document_checks.TRACE_CASES else
                dict(id=key, requirement="E01-TEST", expected=value, observed=value, outcome="passed",
                     **document_details.get(key, {}))
                for key, value in document_checks.VERDICTS.items()
            ],
        },
        "shell": make_shell_report(os_name, revision),
        "window": window,
        "frame": frame,
        "baseline": make_baseline_report(os_name, revision, smoke=smoke_baseline),
        "ci_steps": ci_steps_rep,
    }


def write_report_dir(directory, reports):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    for name, payload in reports.items():
        (directory / f"{name}.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
